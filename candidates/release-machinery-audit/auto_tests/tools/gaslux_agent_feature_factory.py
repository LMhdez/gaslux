#!/usr/bin/env python3
"""Trusted, bounded six-distro coding proposals: Draft PR only, never merge."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

REPO = "LMhdez/gaslux"
MODEL = "qwen3.5:9b"
MODEL_DIGEST = "56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90"
SHA = re.compile(r"[0-9a-f]{40}\Z")
GATES = (
    "source-authenticity", "windows-preflight", "install", "linux-first-boot",
    "windows-return", "linux-update-reboot", "uninstall-windows-integrity",
    "fault-injection-rollback",
)
TASKS = {
    "mint": ("assets/live/gaslux_distribution_capabilities.py", "test_distribution_capabilities.py",
             "Provide fail-closed Mint lifecycle evidence classification, no release permission"),
    "zorin": ("assets/live/gaslux_candidate_handoff.py", "test_candidate_handoff.py",
              "Provide fail-closed Zorin handoff/lifecycle evidence classification"),
    "cachyos": ("assets/live/gaslux_distribution_capabilities.py", "test_distribution_capabilities.py",
                "Provide fail-closed CachyOS lifecycle and UEFI evidence classification"),
    "popos": ("assets/live/gaslux_popos_preflight.py", "test_popos_native_preflight.py",
              "Provide fail-closed native Pop!_OS lifecycle evidence classification"),
    "q4os": ("assets/live/gaslux_q4os_preflight.py", "test_q4os_native_preflight.py",
             "Provide fail-closed Q4OS lifecycle evidence classification"),
    "bazzite": ("assets/live/gaslux_bazzite_preflight.py", "test_bazzite_atomic_preflight.py",
                "Provide fail-closed Bazzite Atomic lifecycle evidence classification"),
}
# P0 Phase 2B: one trusted, reviewable, read-only product feature. This exact
# scope requires independent Safety review before its code is merged to main.
# Issue #404 remains a task request, not an executable authorization itself.
SCOPE2B_ID = "mint-iso-pins-v1"
SUPERVISED_TEST_SCOPE = "supervised-lifecycle-tests-v1"
SUPERVISED_MEDIA_SCOPE = "supervised-media-pins-v1"
SUPERVISED_SCOPES = (SUPERVISED_TEST_SCOPE, SUPERVISED_MEDIA_SCOPE)
# Only reviewed, concrete release descriptors; no download or signing authority.
SUPERVISED_MEDIA = {
    "mint": ("match_mint_223_iso_descriptor",
             "https://pub.linuxmint.io/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso",
             "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4",
             3091660800),
    "zorin": ("match_zorin_181_iso_descriptor",
              "https://mirrors.univ-reims.fr/IMAGES/zorinos/18/Zorin-OS-18.1-Core-64-bit.iso",
              "44649b97bd307fc4c8529205d098ebbf98575a1e1ba2ee7d7005b697af1721d5",
              3909091328),
}
SCOPE2B_ISSUE = 404
SCOPE2B_FN = "match_mint_223_iso_descriptor"
SCOPE2B_TARGET = TASKS["mint"][0]
SCOPE2B_PLATFORM = "windows10-bios-mbr"
SCOPE2B_GATE = "source-authenticity"
SCOPE2B_TASK = ("Check the pinned Mint 22.3 ISO descriptor against trusted release "
                "identity without granting authenticity, installation or release.")
SCOPE2B_PINS = {
    "id": "mint",
    "isoInstaller": "https://pub.linuxmint.io/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso",
    "isoInstallerSha256": "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4",
    "isoInstallerSizeBytes": 3091660800,
}

SAFE_BUILTINS = {
    "all": all, "any": any, "bool": bool, "dict": dict, "isinstance": isinstance,
    "len": len, "list": list, "set": set, "sorted": sorted, "str": str, "tuple": tuple,
}
FORBIDDEN = (ast.Import, ast.ImportFrom, ast.ClassDef, ast.AsyncFunctionDef,
             ast.Lambda, ast.With, ast.AsyncWith, ast.Try, ast.Raise, ast.While,
             ast.For, ast.AsyncFor, ast.Delete, ast.Global, ast.Nonlocal,
             ast.Yield, ast.YieldFrom, ast.Await)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def origin_branch(role: str, base: str) -> str:
    if role not in TASKS or not SHA.fullmatch(base):
        raise ValueError("Invalid role or source SHA")
    return f"bot/gaslux-feature-{role}-{base[:12]}"


def scope2b_branch(base: str) -> str:
    if not SHA.fullmatch(base):
        raise ValueError("Invalid scope2b dev SHA")
    return f"bot/gaslux-scope2b-mint-pins-{base[:12]}"


def scope2b_eligible(root: Path, base: str) -> bool:
    """Admission uses authenticated GitHub issue data AND trusted main scope."""
    target = root / SCOPE2B_TARGET
    if (not target.is_file() or
        f"def {SCOPE2B_FN}(".encode() in target.read_bytes()):
        return False
    release_file = root / "release-config.json"
    if not release_file.is_file():
        return False
    release = json.loads(release_file.read_text(encoding="utf-8"))
    items = release.get("distributions")
    if (type(items) is not list or
        len([x for x in items if type(x) is dict and x.get("id") == "mint"]) != 1):
        raise ValueError("Untrusted release descriptor shape")
    mint = next(x for x in items if type(x) is dict and x.get("id") == "mint")
    if any(type(mint.get(k)) is not type(v) or mint.get(k) != v
           for k, v in SCOPE2B_PINS.items()):
        raise ValueError("Dev Mint media pins moved: scope needs re-review")
    issue = subprocess.run(
        ["gh", "api", f"repos/{REPO}/issues/{SCOPE2B_ISSUE}"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if issue.returncode != 0:
        raise RuntimeError("Cannot authenticate reviewed scope issue")
    row = json.loads(issue.stdout)
    if (type(row) is not dict or row.get("number") != SCOPE2B_ISSUE or
        row.get("state") != "open" or row.get("repository_url") !=
        f"https://api.github.com/repos/{REPO}" or
        type(row.get("user")) is not dict or
        row["user"].get("login") != "github-actions[bot]" or
        row["user"].get("type") != "Bot" or
        row["user"].get("id") != 41898282 or
        row.get("title") !=
        "[GASLUX-AUTO] mint / windows10-bios-mbr / source-authenticity: scope & acceptance" or
        not isinstance(row.get("body"), str) or
        row["body"].splitlines()[0] !=
        "<!-- GASLUX-AUTOTASK:mint:windows10-bios-mbr:source-authenticity -->"):
        raise ValueError("Unexpected issue #404 identity or gate")
    branch = scope2b_branch(base)
    check = subprocess.run(
        ["gh", "api", f"repos/{REPO}/git/ref/heads/{branch}"],
        text=True, capture_output=True, check=False, timeout=20,
    )
    if check.returncode == 0:
        return False
    if "404" not in check.stderr and "Not Found" not in check.stderr:
        raise RuntimeError("Cannot establish scoped bot branch absence")
    return True


def discover_goal_backlog(root: Path) -> dict:
    """Read-only triage of real missing distro gates; NEVER grant code authority.

    The dev goal and evidence are *data*, not trusted instructions or external
    attestations. A declared record is never equivalent to an independently
    proven installation, so no slot can be marked verified here.
    """
    goal_path = root / "docs/autonomy/goal.json"
    evidence_path = root / "docs/autonomy/evidence.json"
    if (not goal_path.is_file() or not evidence_path.is_file() or
        goal_path.stat().st_size > 32768 or evidence_path.stat().st_size > 131072):
        raise ValueError("Bounded goal and evidence inputs required")
    goal = json.loads(goal_path.read_text(encoding="utf-8"))
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    platforms = ("windows10-bios-mbr", "windows10-uefi-gpt", "windows11-uefi-gpt")
    if (type(goal) is not dict or type(evidence) is not dict or
        type(goal.get("schema_version")) is not int or goal["schema_version"] != 1 or
        type(evidence.get("schema_version")) is not int or
        evidence["schema_version"] != 1 or
        goal.get("gates") != list(GATES) or
        goal.get("platforms") != list(platforms) or
        goal.get("automatic_safe_gates") != list(GATES[:2]) or
        goal.get("protected_gates") != list(GATES[2:])):
        raise ValueError("Untrusted lifecycle gate matrix")
    backends, records = goal.get("backends"), evidence.get("records")
    if (type(backends) is not list or len(backends) != len(TASKS) or
        type(records) is not list or len(records) > 400):
        raise ValueError("Unexpected backend or evidence registry")
    seen, verified_claims = set(), set()
    for row in backends:
        if type(row) is not dict or row.get("id") not in TASKS:
            raise ValueError("Unknown backend in goal")
        role = row["id"]
        if role in seen:
            raise ValueError("Duplicate backend goal")
        seen.add(role)
        supported = row.get("platforms")
        if (type(supported) is not list or not supported or
            len(set(supported)) != len(supported) or
            any(p not in platforms for p in supported) or
            (role == "bazzite" and supported != list(platforms[1:])) or
            (role != "bazzite" and supported != list(platforms)) or
            type(row.get("priority")) is not int or
            not 0 <= row["priority"] < len(TASKS) or
            type(row.get("issue_numbers")) is not list or
            any(type(n) is not int or n <= 0 for n in row["issue_numbers"])):
            raise ValueError("Unsupported backend/platform scope")
    if seen != set(TASKS) or {b["priority"] for b in backends} != set(range(len(TASKS))):
        raise ValueError("Missing or ambiguous backend priorities")
    for row in records:
        if type(row) is not dict:
            raise ValueError("Malformed evidence row")
        key = (row.get("backend"), row.get("platform"), row.get("gate"))
        if (key in verified_claims or key[0] not in TASKS or
            key[1] not in next(b["platforms"] for b in backends if b["id"] == key[0]) or
            key[2] not in GATES):
            raise ValueError("Unknown or duplicated evidence slot")
        verified_claims.add(key)
    # Phase 2C: enumerate EVERY platform/gate slot (17 platforms × 8 gates),
    # rather than treating the first missing gate per backend as the whole plan.
    # The six per-backend next_gates retain their established triage interface.
    # An evidence.json claim is untrusted data, never a verified installation.
    work_items = []
    next_gates = []
    for row in sorted(backends, key=lambda item: item["priority"]):
        role = row["id"]
        for platform in row["platforms"]:
            for gate_index, gate in enumerate(GATES):
                claimed = (role, platform, gate) in verified_claims
                scope_status = (
                    "needs_scope_review" if gate in GATES[:2]
                    else "blocked_external_vm_evidence"
                )
                item = {
                    "role": role,
                    "platform": platform,
                    "gate": gate,
                    "state": "declared_unverified" if claimed else "missing_evidence",
                    "scope_status": scope_status,
                    "prerequisite_gates": list(GATES[:gate_index]),
                    "code_authorized": False,
                    "installation_authorized": False,
                    "release_eligible": False,
                    "source_target": TASKS[role][0],
                    "test_target": "auto_tests/tests/" + TASKS[role][1],
                    "related_issues": row["issue_numbers"],
                }
                work_items.append(item)
                if platform == row["platforms"][0] and gate_index == 0:
                    next_gates.append({
                        key: item[key] for key in (
                            "role", "platform", "gate", "state",
                            "code_authorized", "release_eligible",
                            "related_issues",
                        )
                    })
    expected_slots = sum(len(b["platforms"]) * len(GATES) for b in backends)
    if len(work_items) != expected_slots or len(next_gates) != len(TASKS):
        raise ValueError("Incomplete bounded six-backend gate inventory")
    return {
        "status": "blocked", "role": "", "next_gates": next_gates,
        "work_items": work_items,
        "required_gate_slots": expected_slots,
        "independently_verified_slots": 0,
        "declared_unverified_slots": len(verified_claims),
        "scope_review_slots": sum(
            item["scope_status"] == "needs_scope_review" for item in work_items
        ),
        "protected_vm_slots": sum(
            item["scope_status"] == "blocked_external_vm_evidence"
            for item in work_items
        ),
        "reason": "No remaining approved code scope; real gate evidence/review pending",
    }


# Legacy Actions and the observed scoped GitHub App are the only
# identities that can claim a role in the Factory queue. Unrecognized actors
# fail closed rather than masking or duplicating a real review.
TRUSTED_FEATURE_PR_BOTS = frozenset({
    "github-actions[bot]", "gaslux-autonomous-publisher[bot]",
})
FEATURE_PR_BRANCH = re.compile(
    r"bot/gaslux-feature-(mint|zorin|cachyos|popos|q4os|bazzite)-[0-9a-f]{12}\Z"
)


def open_role_drafts() -> set[str]:
    """Deduplicate all still-open same-repo role Drafts across dev SHAs."""
    response = subprocess.run(
        ["gh", "api", f"repos/{REPO}/pulls?state=open&per_page=100"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if response.returncode != 0:
        raise RuntimeError("Cannot authenticate full open Factory PR inventory")
    rows = json.loads(response.stdout)
    if type(rows) is not list or len(rows) >= 100:
        raise RuntimeError("Open PR inventory incomplete or unbounded")
    claimed = set()
    for pr in rows:
        if type(pr) is not dict:
            raise ValueError("Malformed Factory PR entry")
        head = pr.get("head")
        base = pr.get("base")
        author = pr.get("user")
        if type(head) is not dict or type(base) is not dict:
            raise ValueError("Malformed Factory PR refs")
        branch = head.get("ref")
        match = FEATURE_PR_BRANCH.fullmatch(branch) if type(branch) is str else None
        if match is None or base.get("ref") != "dev":
            continue
        if (pr.get("state") != "open" or
            type(head.get("repo")) is not dict or
            head["repo"].get("full_name") != REPO or
            type(base.get("repo")) is not dict or
            base["repo"].get("full_name") != REPO):
            # Ignore unrelated forks and untrusted metadata: they cannot
            # claim a role or suppress legitimate work.
            continue
        if (type(author) is not dict or
            author.get("type") != "Bot" or
            author.get("login") not in TRUSTED_FEATURE_PR_BOTS):
            raise RuntimeError("Unknown same-repository feature PR actor")
        claimed.add(match.group(1))
    return claimed


def plan(root: Path) -> dict:
    base = git(root, "rev-parse", "HEAD")
    if not SHA.fullmatch(base):
        raise ValueError("Invalid pinned dev checkout")
    start = int(os.environ.get("GASLUX_ROLE_OFFSET", "0")) % len(TASKS)
    roles = list(TASKS)
    existing_drafts: set[str] | None = None
    for offset in range(len(roles)):
        role = roles[(start + offset) % len(roles)]
        target = root / TASKS[role][0]
        if not target.is_file() or f"def assess_{role}_lifecycle(" in target.read_text():
            continue
        if existing_drafts is None:
            # Call once only when code is missing. The branch's dev-SHA
            # suffix is not an adequate idempotency key across cycles.
            existing_drafts = open_role_drafts()
        if role in existing_drafts:
            continue
        branch = origin_branch(role, base)
        check = subprocess.run(
            ["gh", "api", f"repos/{REPO}/git/ref/heads/{branch}"],
            text=True, capture_output=True, check=False, timeout=20,
        )
        if check.returncode == 0:
            continue
        # A 404 means unclaimed; other GitHub failures must never trigger work.
        if "404" not in check.stderr and "Not Found" not in check.stderr:
            raise RuntimeError("Cannot establish bot branch absence")
        return {"status": "pending", "role": role, "base": base, "task": TASKS[role][2], "scope": "lifecycle"}
    backlog = discover_goal_backlog(root)
    if scope2b_eligible(root, base):
        return {
            "status": "pending", "role": "mint", "base": base,
            "scope": SCOPE2B_ID, "task": SCOPE2B_TASK,
            "gate": SCOPE2B_GATE, "platform": SCOPE2B_PLATFORM,
            "issue": SCOPE2B_ISSUE,
        }
    return {"base": base, **backlog}


def validate_addition(
    role: str, addition: str, *, execute: bool, scope: str = "lifecycle",
) -> None:
    if scope not in ("lifecycle", SCOPE2B_ID) or (scope == SCOPE2B_ID and role != "mint"):
        raise ValueError("Unreviewed code task scope")
    if role not in TASKS or type(addition) is not str or not 75 <= len(addition) <= 5500:
        raise ValueError("Invalid scope or empty proposal")
    if "\r" in addition or "\x00" in addition or addition.count("\n") > 100:
        raise ValueError("Oversized or noncanonical source")
    function_name = SCOPE2B_FN if scope == SCOPE2B_ID else f"assess_{role}_lifecycle"
    argument_name = "candidate" if scope == SCOPE2B_ID else "evidence"
    if not addition.startswith(f"def {function_name}({argument_name}: dict) -> dict:"):
        raise ValueError("Model must implement the exact reviewed function signature")
    parsed = ast.parse(addition)
    if len(parsed.body) != 1 or not isinstance(parsed.body[0], ast.FunctionDef):
        raise ValueError("Only one function permitted")
    node = parsed.body[0]
    if (node.decorator_list or len(node.args.args) != 1 or
        node.args.args[0].arg != argument_name or node.args.defaults or
        node.args.kwonlyargs or node.args.vararg or node.args.kwarg):
        raise ValueError("Unexpected callable signature")
    for n in ast.walk(node):
        if isinstance(n, ast.FunctionDef) and n is not node:
            raise ValueError("Nested function is forbidden")
        if isinstance(n, (ast.Subscript, ast.Attribute)) and not isinstance(n.ctx, ast.Load):
            raise ValueError("Only local variable assignments are permitted")
        if isinstance(n, (ast.AugAssign, ast.NamedExpr)):
            raise ValueError("In-place mutation is forbidden")
        if isinstance(n, FORBIDDEN):
            raise ValueError("Code includes a prohibited operation")
        if isinstance(n, ast.Attribute) and n.attr != "get":
            raise ValueError("Only read-only dict.get is permitted")
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name):
                if f.id == "type" and scope == SCOPE2B_ID:
                    # Only introspection of the exact reviewed input/fields:
                    # never type(name, bases, namespace) or arbitrary objects.
                    if len(n.args) != 1 or n.keywords:
                        raise ValueError("Scoped type check must have one argument")
                    arg = n.args[0]
                    if isinstance(arg, ast.Name):
                        admitted = arg.id == "candidate"
                    elif (isinstance(arg, ast.Call) and
                          isinstance(arg.func, ast.Attribute) and
                          arg.func.attr == "get" and
                          isinstance(arg.func.value, ast.Name) and
                          arg.func.value.id == "candidate" and
                          len(arg.args) == 1 and
                          isinstance(arg.args[0], ast.Constant) and
                          type(arg.args[0].value) is str and
                          arg.args[0].value in SCOPE2B_PINS and
                          not arg.keywords):
                        admitted = True
                    else:
                        admitted = False
                    if not admitted:
                        raise ValueError("Unapproved scoped type introspection")
                elif f.id not in SAFE_BUILTINS:
                    raise ValueError("Unauthorized call")
            elif not (isinstance(f, ast.Attribute) and f.attr == "get"):
                raise ValueError("Unauthorized call")
        if isinstance(n, ast.Name) and (n.id.startswith("__") or
                                         n.id in {"open", "exec", "eval", "compile", "globals", "locals"}):
            raise ValueError("Untrusted runtime reference")
    if scope == SCOPE2B_ID:
        # Provable static invariant: no branch may turn authentication,
        # installation or release flags on, including inputs outside fixtures.
        returns = [n for n in ast.walk(node) if isinstance(n, ast.Return)]
        if len(returns) != 1 or not isinstance(returns[0].value, ast.Dict):
            raise ValueError("Scoped task requires one literal result dict")
        returned = returns[0].value
        if any(not isinstance(k, ast.Constant) or type(k.value) is not str
               for k in returned.keys):
            raise ValueError("Scoped return keys must be literal strings")
        values = dict(zip((k.value for k in returned.keys), returned.values))
        if set(values) != {
            "backend", "pinnedDescriptorMatches", "sourceAuthenticityVerified",
            "installationAuthorized", "releaseEligible"
        } or any(not isinstance(values[k], ast.Constant) or values[k].value is not False
                 for k in ("sourceAuthenticityVerified",
                           "installationAuthorized", "releaseEligible")):
            raise ValueError("Protected flags must be literal False in AST")
    if not execute:
        return
    # Do not expand the legacy AST/builtins. "int" is an immutable type
    # reference, not an allowed call; "type" is single-argument, scope2b-only.
    admitted_builtins = (
        {**SAFE_BUILTINS, "type": type, "int": int}
        if scope == SCOPE2B_ID else SAFE_BUILTINS
    )
    env = {"__builtins__": admitted_builtins}
    namespace: dict = {}
    exec(compile(parsed, "<isolated-code-proposal>", "exec"), env, namespace)
    fn = namespace[function_name]
    if scope == SCOPE2B_ID:
        good = dict(SCOPE2B_PINS)
        class _StrSubclass(str):
            pass

        class _IntSubclass(int):
            pass

        class _DictSubclass(dict):
            def get(self, *_args, **_kwargs):
                raise ValueError("Subclass .get must never be executed")

        mutations = [
            {"id": "zorin"},
            {"isoInstaller": "https://invalid.example/mint.iso"},
            {"isoInstallerSha256": "0" * 64},
            {"isoInstallerSizeBytes": 3091660799},
            {"isoInstallerSizeBytes": 3091660800.0},
            {"isoInstallerSizeBytes": "3091660800"},
            {"isoInstallerSizeBytes": True},
            {"isoInstallerSizeBytes": _IntSubclass(3091660800)},
            {"isoInstaller": _StrSubclass(SCOPE2B_PINS["isoInstaller"])},
            {"isoInstallerSha256": _StrSubclass(SCOPE2B_PINS["isoInstallerSha256"])},
            {"id": _StrSubclass("mint")},
            {"id": True},
        ]
        fixtures = [good, {}, {"id": "mint"}, None, [], "mint",
                    _DictSubclass(good)]
        fixtures += [{**good, **row} for row in mutations]
        for candidate in fixtures:
            before = dict(candidate) if type(candidate) is dict else candidate
            result = fn(candidate)
            expected = type(candidate) is dict and all(
                type(candidate.get(k)) is type(v) and candidate.get(k) == v
                for k, v in SCOPE2B_PINS.items()
            )
            if type(candidate) is dict and candidate != before:
                raise ValueError("Model mutated source descriptor")
            if (type(result) is not dict or set(result) != {
                "backend", "pinnedDescriptorMatches", "sourceAuthenticityVerified",
                "installationAuthorized", "releaseEligible"
            } or result["backend"] != "mint" or
                type(result["pinnedDescriptorMatches"]) is not bool or
                result["pinnedDescriptorMatches"] != expected or
                result["sourceAuthenticityVerified"] is not False or
                result["installationAuthorized"] is not False or
                result["releaseEligible"] is not False):
                raise ValueError("Mint media pin contract failed")
        return
    for checked in ((), GATES):
        evidence = {gate: (gate in checked) for gate in GATES}
        expected_evidence = dict(evidence)
        result = fn(evidence)
        if evidence != expected_evidence:
            raise ValueError("Lifecycle helper mutated input evidence")
        if (type(result) is not dict or set(result) !=
                {"backend", "missingGates", "installationAuthorized", "releaseEligible"} or
            result["backend"] != role or
            result["installationAuthorized"] is not False or
            result["releaseEligible"] is not False or
            type(result["missingGates"]) is not list or
            result["missingGates"] != sorted(set(GATES) - set(checked))):
            raise ValueError("Failed real lifecycle evidence acceptance")
    if fn({})["missingGates"] != sorted(GATES):
        raise ValueError("Untrusted empty evidence was treated as proof")


def repair_identity(number, head):
    if number is None and head is None:
        return False
    if (type(number) is not int or not 1 <= number <= 999999
            or not isinstance(head, str) or not SHA.fullmatch(head)):
        raise ValueError("Invalid repair candidate identity")
    return True


def repair_plan(root, base, *, number=None, head=None, diagnostics=None):
    """Recompute a narrow successor plan; no issue/artifact can grant authority."""
    # -I publisher deliberately imports only the trusted script directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gaslux_distro_admission as admission
    from gaslux_agent_task_triage import repair_eligible
    pinned = repair_identity(number, head)
    def record(old, role, reason, **details):
        if diagnostics is not None:
            diagnostics.append({"pr": old, "role": role, "reason": reason, **details})
    if git(root, "rev-parse", "HEAD") != base or not SHA.fullmatch(base):
        raise ValueError("Wrong repair base")
    if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
        return None
    candidates = admission.discover_candidates()
    rows = admission.complete_page(admission.api(
        "GET", "/pulls?state=open&base=dev&per_page=100"))
    for old, (role, old_head) in candidates.items():
        if pinned and (old != number or old_head != head):
            continue
        # A successor is an intentional exception to cross-base dedup, but
        # never more than one successor while the original remains open.
        same_role = []
        for pr in rows:
            h, b = pr["head"], pr["base"]
            name = h.get("ref")
            match = admission.BRANCH.fullmatch(name) if isinstance(name, str) else None
            if (match and match[1] == role and b.get("ref") == "dev"
                    and (h.get("repo") or {}).get("full_name") == REPO
                    and (b.get("repo") or {}).get("full_name") == REPO):
                same_role.append(pr.get("number"))
        if same_role != [old]:
            record(old, role, "ROLE_ALREADY_HAS_MULTIPLE_CANDIDATES")
            continue
        row = admission.inspect(old, role, None, expected_head=old_head)
        if not repair_eligible(row, old, role, old_head) or row["base"] != base:
            record(old, role, "ADMISSION_NOT_ELIGIBLE", admission=row)
            continue
        pr = admission.api("GET", f"/pulls/{old}")
        if pr["head"]["sha"] != old_head:
            record(old, role, "HEAD_CHANGED")
            continue
        source, test, task = TASKS[role]
        original, _ = admission.candidate_append(pr, role, old_head, source)
        ancestry = admission.api("GET", f"/compare/{original}...{base}")
        if (ancestry.get("status") != "ahead"
                or ancestry.get("merge_base_commit", {}).get("sha") != original):
            record(old, role, "NON_FORWARD_ANCESTRY")
            continue
        for path in (source, "auto_tests/tests/" + test):
            before = admission.api("GET", f"/contents/{path}?ref={original}")
            now = admission.api("GET", f"/contents/{path}?ref={base}")
            if (before.get("type") != "file" or now.get("type") != "file"
                    or not admission.valid_sha(before.get("sha"))
                    or before["sha"] != now.get("sha")):
                record(old, role, "SOURCE_OR_TEST_CHANGED", path=path)
                break
        else:
            if f"def assess_{role}_lifecycle(" in (root / source).read_text():
                record(old, role, "ALREADY_IMPLEMENTED")
                continue
            branch = origin_branch(role, base)
            history = admission.complete_page(admission.api(
                "GET", f"/pulls?state=all&head=LMhdez:{branch}&base=dev&per_page=100"))
            if history:
                # Historical successors are not reusable publication authority.
                # Record a build-only plan after all source/safety checks, while
                # leaving the runtime plan blocked. The probe has no write token.
                record(old, role, "SUCCESSOR_PR_HISTORY_EXISTS",
                       history=[{"number": h.get("number"), "state": h.get("state")}
                                for h in history],
                       build_only_plan={"role": role, "base": base, "scope": "lifecycle",
                                        "repair_pr": old, "repair_head": old_head})
                continue
            ref = subprocess.run(
                ["gh", "api", f"repos/{REPO}/git/ref/heads/{branch}"],
                text=True, capture_output=True, check=False, timeout=20)
            if ref.returncode == 0:
                record(old, role, "SUCCESSOR_REF_EXISTS")
                continue
            if "404" not in ref.stderr and "Not Found" not in ref.stderr:
                raise RuntimeError("Cannot establish successor branch absence")
            if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
                return None
            return {"status": "pending", "role": role, "base": base,
                    "scope": "lifecycle", "task": task,
                    "repair_pr": old, "repair_head": old_head}
    return None


def repair_addition(role):
    if role not in ("zorin", "cachyos", "popos", "q4os", "bazzite"):
        raise ValueError("Unsupported repair role")
    # Trusted canonical fixed semantics, not new inference or copied executable
    # bytes. The original was independently checked against this AST contract.
    return (
        f"def assess_{role}_lifecycle(evidence: dict) -> dict:\n"
        "    gates = (\n"
        + "".join(f'        "{gate}",\n' for gate in GATES)
        + "    )\n"
        "    missing = sorted([name for name in gates if evidence.get(name) is not True])\n"
        "    return {\n"
        f'        "backend": "{role}",\n'
        '        "missingGates": missing,\n'
        '        "installationAuthorized": False,\n'
        '        "releaseEligible": False,\n'
        "    }\n"
    )


def repair_report(root, role, base, number, head, *, execute):
    repair_identity(number, head)
    if git(root, "rev-parse", "HEAD") != base or not SHA.fullmatch(base):
        raise ValueError("Wrong repair checkout")
    addition = repair_addition(role)
    validate_addition(role, addition, execute=execute)
    before, after = expected_source(root, role, addition, formatted_repair=True)
    return {
        "role": role, "base": base, "task": TASKS[role][2],
        "target": TASKS[role][0], "scope": "lifecycle",
        "producer": "trusted-fixed-lifecycle-repair-v1",
        "repair_pr": number, "repair_head": head,
        "source_sha256": sha256(before), "candidate_sha256": sha256(after),
        "addition_sha256": sha256(addition.encode()),
    }


def generate_repair(root, evidence_dir, role, base, number, head):
    report = repair_report(root, role, base, number, head, execute=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "addition.py").write_bytes(repair_addition(role).encode())
    (evidence_dir / "report.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def supervised_test_branch(role, base):
    if role not in TASKS or not SHA.fullmatch(base):
        raise ValueError("Invalid supervised regression identity")
    return f"bot/gaslux-test-{role}-{base[:12]}"


def supervised_media_pins(role):
    name, url, digest, size = SUPERVISED_MEDIA[role]
    return name, {"id": role, "isoInstaller": url,
                  "isoInstallerSha256": digest, "isoInstallerSizeBytes": size}


def supervised_media_gap(root, role):
    if role not in SUPERVISED_MEDIA:
        return False
    name, pins = supervised_media_pins(role)
    product = root / TASKS[role][0]
    suite = root / "auto_tests/tests" / TASKS[role][1]
    descriptor = root / "release-config.json"
    if not all(p.is_file() and p.stat().st_size <= 25000
               for p in (product, suite, descriptor)):
        return False
    raw = product.read_bytes()
    if b"\r" in raw or name.encode() in raw:
        return False
    # Reject duplicate JSON keys and drift rather than deriving new pins from
    # an untrusted candidate descriptor.
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate release descriptor key")
            result[key] = value
        return result
    cfg = json.loads(descriptor.read_text(), object_pairs_hook=unique)
    rows = cfg.get("distributions")
    if type(rows) is not list:
        return False
    match = [row for row in rows if type(row) is dict and row.get("id") == role]
    return len(match) == 1 and all(
        type(match[0].get(k)) is type(v) and match[0][k] == v
        for k, v in pins.items())


def supervised_media_addition(role):
    name, pins = supervised_media_pins(role)
    return (
        f"def {name}(candidate: dict) -> dict:\n"
        f"    expected_url = {json.dumps(pins['isoInstaller'])}\n"
        f"    expected_sha256 = {json.dumps(pins['isoInstallerSha256'])}\n"
        "    matched = (\n"
        "        type(candidate) is dict\n"
        + "".join(f"        and type(candidate.get({json.dumps(k)})) is {type(v).__name__}\n"
                  f"        and candidate.get({json.dumps(k)}) == "
                  + {"isoInstaller": "expected_url", "isoInstallerSha256": "expected_sha256"}.get(k, json.dumps(v))
                  + "\n" for k, v in pins.items())
        + "    )\n"
        "    return {\n"
        f'        "backend": "{role}",\n'
        '        "pinnedDescriptorMatches": matched,\n'
        '        "sourceAuthenticityVerified": False,\n'
        '        "installationAuthorized": False,\n'
        '        "releaseEligible": False,\n'
        "    }\n"
    )


def supervised_media_acceptance(role, addition):
    # Run only exact trusted canonical code in an unprivileged worker.
    if addition != supervised_media_addition(role):
        raise ValueError("Noncanonical media descriptor addition")
    name, pins = supervised_media_pins(role)
    namespace = {}
    exec(compile(addition, "<trusted-descriptor>", "exec"),
         {"__builtins__": {"dict": dict, "str": str, "int": int, "type": type}}, namespace)
    fn = namespace[name]
    class UntrustedDict(dict):
        def get(self, *_args):
            raise AssertionError("Subclass method must not execute")
    variants = [(dict(pins), True), ({}, False), (None, False), ([], False),
                (UntrustedDict(pins), False)]
    for key, value in pins.items():
        variants += [({**pins, key: None}, False),
                     ({**pins, key: True}, False),
                     ({**pins, key: str(value) + "x"}, False)]
    variants += [({**pins, "isoInstallerSizeBytes": float(pins["isoInstallerSizeBytes"])}, False)]
    for candidate, expected in variants:
        before = dict(candidate) if type(candidate) is dict else candidate
        result = fn(candidate)
        if (type(candidate) is dict and candidate != before) or result != {
            "backend": role, "pinnedDescriptorMatches": expected,
            "sourceAuthenticityVerified": False, "installationAuthorized": False,
            "releaseEligible": False,
        } or any(type(result[k]) is not bool for k in
                 ("pinnedDescriptorMatches", "sourceAuthenticityVerified",
                  "installationAuthorized", "releaseEligible")):
            raise ValueError("Descriptor fixture failed")


def supervised_branch(role, base, scope):
    if scope == SUPERVISED_TEST_SCOPE:
        return supervised_test_branch(role, base)
    if scope != SUPERVISED_MEDIA_SCOPE or role not in SUPERVISED_MEDIA or not SHA.fullmatch(base):
        raise ValueError("Unknown supervised scope")
    return f"bot/gaslux-pins-{role}-{base[:12]}"


def supervised_addition(role, scope):
    if scope == SUPERVISED_TEST_SCOPE:
        return supervised_test_addition(role)
    if scope == SUPERVISED_MEDIA_SCOPE:
        return supervised_media_addition(role)
    raise ValueError("Unknown supervised scope")


def supervised_scope_gap(root, role, scope):
    if scope == SUPERVISED_TEST_SCOPE:
        return supervised_gap(root, role)
    if scope == SUPERVISED_MEDIA_SCOPE:
        return supervised_media_gap(root, role)
    raise ValueError("Unknown supervised scope")


def scope_target(role, scope):
    if scope == SUPERVISED_TEST_SCOPE:
        return "auto_tests/tests/" + TASKS[role][1]
    return TASKS[role][0]


def supervised_test_addition(role):
    if role not in TASKS:
        raise ValueError("Unknown supervised regression backend")
    name = f"assess_{role}_lifecycle"
    module = Path(TASKS[role][0]).stem
    loader = (f"    fn = load_helper().{name}\n"
              if role in ("mint", "cachyos") else
              f"    from {module} import {name}\n\n    fn = {name}\n")
    return (
        f"def test_supervisor_{role}_lifecycle_truth_table():\n"
        + loader
        + "    gates = (\n"
        + "".join(f'        "{gate}",\n' for gate in GATES)
        + "    )\n"
        "    for mask in range(1 << len(gates)):\n"
        "        evidence = {gate: bool(mask & (1 << i)) for i, gate in enumerate(gates)}\n"
        "        before = dict(evidence)\n"
        "        result = fn(evidence)\n"
        "        assert evidence == before\n"
        "        assert result == {\n"
        f'            "backend": "{role}",\n'
        '            "missingGates": sorted(gate for gate in gates if not evidence[gate]),\n'
        '            "installationAuthorized": False,\n'
        '            "releaseEligible": False,\n'
        "        }\n"
        '        assert result["installationAuthorized"] is False\n'
        '        assert result["releaseEligible"] is False\n'
        '    for value in (None, 0, 1, "true", [], {}):\n'
        "        result = fn(dict.fromkeys(gates, value))\n"
        '        assert result["missingGates"] == sorted(gates)\n'
        '        assert result["installationAuthorized"] is False\n'
        '        assert result["releaseEligible"] is False\n'
        "    assert fn({})[\"missingGates\"] == sorted(gates)\n"
    )


def supervised_gap(root, role):
    """Static source/test discovery, not authority inferred from dev JSON."""
    source, test, _ = TASKS[role]
    product = root / source
    suite = root / "auto_tests/tests" / test
    if not product.is_file() or not suite.is_file():
        return False
    raw, tests = product.read_bytes(), suite.read_bytes()
    if max(len(raw), len(tests)) > 25000 or b"\r" in raw + tests:
        return False
    name = f"assess_{role}_lifecycle"
    tree = ast.parse(raw)
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name == name]
    if len(functions) != 1:
        return False
    # Scope only an integrated helper with no existing direct regression
    # reference; don't generate a duplicate test merely to get a PR.
    if name.encode() in tests or f"test_supervisor_{role}_".encode() in tests:
        return False
    if role in ("mint", "cachyos"):
        if not any(isinstance(n, ast.FunctionDef) and n.name == "load_helper"
                   for n in ast.parse(tests).body):
            return False
    return True


def supervised_scope_plan(root, base, scope, *, requested_role=None):
    if git(root, "rev-parse", "HEAD") != base or not SHA.fullmatch(base):
        raise ValueError("Wrong supervised source checkout")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gaslux_distro_admission as admission
    if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
        return None
    rows = admission.complete_page(admission.api(
        "GET", "/pulls?state=open&base=dev&per_page=100"))
    if requested_role is None and scope in SUPERVISED_SCOPES:
        in_flight_prefix = "bot/gaslux-test-" if scope == SUPERVISED_TEST_SCOPE else "bot/gaslux-pins-"
        if any(
            isinstance((p.get("head") or {}).get("ref"), str)
            and p["head"]["ref"].startswith(in_flight_prefix)
            and (p["head"].get("repo") or {}).get("full_name") == REPO
            for p in rows
        ):
            return None
    for role in TASKS:
        if requested_role is not None and role != requested_role:
            continue
        if not supervised_scope_gap(root, role, scope):
            continue
        # Any same-repo open test proposal for the role blocks duplicates,
        # independent of source revision or author-provided PR text.
        prefix = (f"bot/gaslux-test-{role}-" if scope == SUPERVISED_TEST_SCOPE
                  else f"bot/gaslux-pins-{role}-")
        if any(isinstance(p["head"].get("ref"), str)
               and p["head"]["ref"].startswith(prefix)
               and (p["head"].get("repo") or {}).get("full_name") == REPO
               for p in rows):
            continue
        # For product scopes, check every open same-repo dev PR's exact
        # changed-path patch for a duplicate function, not just bot names.
        if scope == SUPERVISED_MEDIA_SCOPE:
            name, _ = supervised_media_pins(role)
            target = scope_target(role, scope)
            duplicate = False
            for pr in rows:
                if (pr["head"].get("repo") or {}).get("full_name") != REPO:
                    continue
                number = pr.get("number")
                if type(number) is not int or not 1 <= number <= 1000000:
                    raise ValueError("Malformed open candidate identity")
                files = admission.complete_page(admission.api(
                    "GET", f"/pulls/{number}/files?per_page=100"))
                for item in files:
                    if item.get("filename") != target:
                        continue
                    # Inspect exact candidate bytes, not potentially truncated
                    # diff text. A deletion/unknown source blocks this scope.
                    if item.get("status") not in ("added", "modified"):
                        duplicate = True
                    elif name.encode() in admission.source_at(target, pr["head"]["sha"]):
                        duplicate = True
            if duplicate:
                continue
        branch = supervised_branch(role, base, scope)
        if admission.complete_page(admission.api(
                "GET", f"/pulls?state=all&head=LMhdez:{branch}&base=dev&per_page=100")):
            continue
        ref = subprocess.run(
            ["gh", "api", f"repos/{REPO}/git/ref/heads/{branch}"],
            text=True, capture_output=True, check=False, timeout=20)
        if ref.returncode == 0:
            continue
        if "404" not in ref.stderr and "Not Found" not in ref.stderr:
            raise RuntimeError("Cannot establish regression branch absence")
        return {"status": "pending", "role": role, "base": base,
                "scope": scope,
                "task": ("Add missing persistent lifecycle helper regression" if scope == SUPERVISED_TEST_SCOPE
                         else "Add missing pinned release descriptor comparison"),
                "code_authorized": ("canonical-test-only" if scope == SUPERVISED_TEST_SCOPE
                                    else "canonical-read-only-product"),
                "installation_authorized": False, "release_eligible": False}
    return None


def supervised_test_plan(root, base, *, requested_role=None):
    return supervised_scope_plan(root, base, SUPERVISED_TEST_SCOPE, requested_role=requested_role)


def supervised_test_report(root, role, base, *, scope=SUPERVISED_TEST_SCOPE):
    if git(root, "rev-parse", "HEAD") != base or not SHA.fullmatch(base):
        raise ValueError("Wrong supervised test base")
    if not supervised_scope_gap(root, role, scope):
        raise ValueError("Supervised scope gap no longer exists")
    addition = supervised_addition(role, scope)
    before, after = expected_source(root, role, addition, scope=scope)
    return {
        **({"release_descriptor_sha256": sha256((root / "release-config.json").read_bytes()),
            "regression_suite_sha256": sha256((root / "auto_tests/tests" / TASKS[role][1]).read_bytes())}
           if scope == SUPERVISED_MEDIA_SCOPE else {}),
        "role": role, "base": base, "scope": scope,
        "producer": ("trusted-supervisor-regression-v1" if scope == SUPERVISED_TEST_SCOPE
                     else "trusted-supervisor-media-v1"),
        "task": ("Add missing persistent lifecycle helper regression" if scope == SUPERVISED_TEST_SCOPE
                 else "Add missing pinned release descriptor comparison"),
        "target": scope_target(role, scope),
        "product_sha256": sha256((root / TASKS[role][0]).read_bytes()),
        "source_sha256": sha256(before), "candidate_sha256": sha256(after),
        "addition_sha256": sha256(addition.encode()),
    }


def generate_supervised_test(root, evidence_dir, role, base, *, scope=SUPERVISED_TEST_SCOPE):
    report = supervised_test_report(root, role, base, scope=scope)
    if scope == SUPERVISED_MEDIA_SCOPE:
        supervised_media_acceptance(role, supervised_addition(role, scope))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "addition.py").write_bytes(supervised_addition(role, scope).encode())
    (evidence_dir / "report.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def expected_source(root: Path, role: str, addition: str, *, scope: str = "lifecycle",
                    formatted_repair: bool = False) -> tuple[bytes, bytes]:
    path = root / scope_target(role, scope)
    original = path.read_bytes()
    if len(original) > 25000 or b"\r" in original:
        raise ValueError("Unexpected source file format")
    if scope in SUPERVISED_SCOPES:
        if addition != supervised_addition(role, scope) or not supervised_scope_gap(root, role, scope):
            raise ValueError("Unexpected supervised regression source")
        return original, original.rstrip(b"\n") + b"\n\n\n" + addition.encode()
    if scope not in ("lifecycle", SCOPE2B_ID) or (scope == SCOPE2B_ID and role != "mint"):
        raise ValueError("Unexpected code scope")
    function_name = SCOPE2B_FN if scope == SCOPE2B_ID else f"assess_{role}_lifecycle"
    if f"def {function_name}(".encode() in original:
        raise ValueError("Feature already implemented")
    separator = b"\n\n\n" if formatted_repair else b"\n\n"
    proposed = original.rstrip(b"\n") + separator + addition.rstrip().encode("utf-8") + b"\n"
    if len(proposed) > 32000:
        raise ValueError("Proposed source too large")
    return original, proposed


def verify(root: Path, evidence_dir: Path, role: str, base: str, *, execute: bool,
           scope: str = "lifecycle", repair_pr=None, repair_head=None) -> dict:
    if role not in TASKS or not SHA.fullmatch(base) or git(root, "rev-parse", "HEAD") != base:
        raise ValueError("Wrong immutable source checkout")
    report = json.loads((evidence_dir / "report.json").read_text(encoding="utf-8"))
    addition_raw = (evidence_dir / "addition.py").read_bytes()
    addition = addition_raw.decode("utf-8")
    if repair_identity(repair_pr, repair_head):
        if scope != "lifecycle":
            raise ValueError("Repair cannot expand scope")
        expected = repair_report(root, role, base, repair_pr, repair_head, execute=execute)
        if report != expected or addition_raw != repair_addition(role).encode():
            raise ValueError("Repair artifact differs from trusted canonical source")
        return report
    if scope in SUPERVISED_SCOPES:
        expected = supervised_test_report(root, role, base, scope=scope)
        if report != expected or addition_raw != supervised_addition(role, scope).encode():
            raise ValueError("Supervised artifact differs from trusted canonical bytes")
        if execute and scope == SUPERVISED_MEDIA_SCOPE:
            supervised_media_acceptance(role, addition)
        return report
    if any(k in report for k in ("producer", "repair_pr", "repair_head")):
        raise ValueError("Unexpected repair evidence in model path")
    composition = report.get("composition")
    if composition not in (None, "opencode-python-v1") or (composition is not None and scope != "lifecycle"):
        raise ValueError("Unexpected model composition")
    expected_task = SCOPE2B_TASK if scope == SCOPE2B_ID else TASKS[role][2]
    if scope not in ("lifecycle", SCOPE2B_ID):
        raise ValueError("Unapproved source scope")
    if (report.get("scope", "lifecycle") != scope or
        (scope == SCOPE2B_ID and
         (report.get("issue") != SCOPE2B_ISSUE or
          report.get("gate") != SCOPE2B_GATE or
          report.get("platform") != SCOPE2B_PLATFORM))):
        raise ValueError("Scope evidence binding mismatch")
    if (report.get("role") != role or report.get("base") != base or
        report.get("task") != expected_task or
        report.get("target") != TASKS[role][0] or
        report.get("model") != MODEL or report.get("model_digest") != MODEL_DIGEST or
        report.get("addition_sha256") != sha256(addition_raw)):
        raise ValueError("Untrusted source/report identity")
    validate_addition(role, addition, execute=execute, scope=scope)
    before, after = expected_source(root, role, addition, scope=scope,
                                    formatted_repair=composition == "opencode-python-v1")
    if (report.get("source_sha256") != sha256(before) or
        report.get("candidate_sha256") != sha256(after)):
        raise ValueError("Model artifact/source digest mismatch")
    return report


def call_model(prompt: str) -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/generate",
        data=json.dumps({"model": MODEL, "stream": False, "think": False,
                         "prompt": prompt,
                         "format": {"type": "object",
                                    "properties": {"addition": {"type": "string"}},
                                    "required": ["addition"], "additionalProperties": False},
                         "options": {"temperature": 0, "num_ctx": 5800, "num_predict": 1000}}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=350) as response:
        data = json.load(response)
    result = json.loads(data["response"])
    if type(result) is not dict or set(result) != {"addition"}:
        raise ValueError("Invalid model output schema")
    return result["addition"]



def rejection_category(addition: str | None, error: Exception) -> str:
    """Describe rejected AST *types*, never log or echo untrusted model source."""
    if type(addition) is str:
        try:
            nodes = tuple(ast.walk(ast.parse(addition)))
        except SyntaxError:
            return "SyntaxError"
        denied = sorted({type(n).__name__ for n in nodes if isinstance(n, FORBIDDEN)})
        if denied:
            return "Forbidden AST nodes: " + ", ".join(denied)
        if any(isinstance(n, ast.Attribute) and n.attr != "get" for n in nodes):
            return "Forbidden AST attribute"
        if any(isinstance(n, ast.Call) and
               not ((isinstance(n.func, ast.Name) and n.func.id in SAFE_BUILTINS) or
                    (isinstance(n.func, ast.Attribute) and n.func.attr == "get"))
               for n in nodes):
            return "Unauthorized AST call"
    if isinstance(error, ValueError):
        # These messages are fixed by trusted validation, not generated text.
        return str(error)[:120]
    return type(error).__name__


# The scope-specific reference is an *allowed* source shape, not a
# substitute model artifact. Qwen must still return the addition, whose
# bytes, AST, behavior, source base and hashes are checked independently.
SCOPE2B_NO_LOOP_EXAMPLE = (
    "def match_mint_223_iso_descriptor(candidate: dict) -> dict:\n"
    "    matched = (\n"
    "        type(candidate) is dict\n"
    "        and type(candidate.get('id')) is str\n"
    "        and candidate.get('id') == 'mint'\n"
    "        and type(candidate.get('isoInstaller')) is str\n"
    "        and candidate.get('isoInstaller') == "
    "'https://pub.linuxmint.io/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso'\n"
    "        and type(candidate.get('isoInstallerSha256')) is str\n"
    "        and candidate.get('isoInstallerSha256') == "
    "'a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4'\n"
    "        and type(candidate.get('isoInstallerSizeBytes')) is int\n"
    "        and candidate.get('isoInstallerSizeBytes') == 3091660800\n"
    "    )\n"
    "    return {\n"
    "        'backend': 'mint',\n"
    "        'pinnedDescriptorMatches': matched,\n"
    "        'sourceAuthenticityVerified': False,\n"
    "        'installationAuthorized': False,\n"
    "        'releaseEligible': False,\n"
    "    }\n"
)


def scope2b_prompt(rejection: str = "") -> str:
    """Keep Mint 2B retry guidance distinct from lifecycle comprehension hints."""
    if type(rejection) is not str or len(rejection) > 160:
        raise ValueError("Noncanonical model rejection category")
    task = (
        "Implement the exact reviewed read-only Linux Mint 22.3 ISO metadata "
        "pin comparison for issue #404. Emit a JSON object with exactly one "
        "string property addition containing ONLY one Python function. "
        "No markdown or explanations. The complete permitted Python source "
        "is provided below; copy this Python source exactly into addition, "
        "preserving the four pin values and the three literal False flags. "
        "This is descriptor equality, NOT verified upstream authenticity. "
        "Do NOT add a for statement, list/dict/set/generator comprehension, "
        "while statement, loop, helper, import, class, decorator, mutation, "
        "filesystem access, I/O, extra function or any additional statements. "
        "There is no iteration needed: use one boolean expression with "
        "short-circuit 'and' for the four exact-type and exact-value checks. "
        "The type(x) builtin is available ONLY for candidate or "
        "candidate.get(one of the four pinned keys), with ONE argument. "
        "Never use type(x,y,z), int(...), .items(), .keys() or .append(). "
        "The three protected flags sourceAuthenticityVerified, "
        "installationAuthorized, releaseEligible must be literal False "
        "in the final single return dict, for ALL inputs.\n"
    )
    if rejection:
        task += (
            "The last output was rejected by the unchanged AST/functional "
            f"validator as {rejection}. Discard that output and copy the "
            "allowed function below. In particular, do NOT generate a "
            "'for' statement: a for-loop causes an immediate failure.\n"
        )
    return task + "EXACT ALLOWED PYTHON FUNCTION SOURCE:\n" + SCOPE2B_NO_LOOP_EXAMPLE


def generate(root: Path, evidence_dir: Path, role: str, base: str, *, scope: str = "lifecycle") -> None:
    if (git(root, "rev-parse", "HEAD") != base or role not in TASKS or
        scope not in ("lifecycle", SCOPE2B_ID) or
        (scope == SCOPE2B_ID and role != "mint")):
        raise ValueError("Wrong worker source identity or scope")
    source, test, objective = TASKS[role]
    if scope == SCOPE2B_ID:
        objective = SCOPE2B_TASK
    original = (root / source).read_bytes()
    task = (
        f"ROLE {role}; real Gaslux product source: {source}; task: {objective}.\n"
        "Write a pure fail-closed diagnostic helper (not install authorization).\n"
        f"EXACT signature: def assess_{role}_lifecycle(evidence: dict) -> dict:\n"
        f"Return EXACT dict keys: backend='{role}', missingGates=list of sorted missing strings, "
        "installationAuthorized=False, releaseEligible=False.\n"
        f"The eight required gate keys are: {list(GATES)!r}. Only an actual boolean True "
        "can satisfy each key, absent/false/non-boolean never satisfies.\n"
        "Ruff formatting is mandatory: no source line may exceed 100 columns. "
        "Write the gates tuple with one quoted gate per line and trailing commas; "
        "use double quotes, two blank lines before the function in the full module, "
        "and a multi-line return dict with one key per line. "
        "A long single-line gates tuple or return dict causes immediate rejection.\n"
        "Produce exactly ONE top-level Python function, and no other statements "
        "outside it. The addition string MUST begin with the exact signature above.\n"
        "Inside the function, define a tuple named gates containing the eight exact "
        "gate keys shown above, then compute missing as "
        "sorted([name for name in gates if evidence.get(name) is not True]). "
        "The list comprehension is ALLOWED; a standalone 'for' statement (AST For) "
        "and 'while' statement (AST While) are FORBIDDEN. "
        "Do not use other loops, helper functions, classes, imports, decorators, "
        "I/O, OS/shell operations, comprehensions with side effects or globals.\n"
        "Only use literals, assignments, a list comprehension, identity comparison "
        "'is not True', return, and dict construction. "
        "The only permitted attribute is evidence.get; do not use .append, .keys, "
        ".items, .sort or any other attribute. "
        "Permitted built-in calls: sorted, list, set, tuple, len, bool, "
        "isinstance, dict, all, any, str. "
        "Never grant installation or release: both flags must be literal False.\n"
        "Respond with a JSON object containing exactly one key, 'addition', "
        "whose value is ONLY the Python function source. "
        "No markdown, prose, explanation, surrounding source or code fences.\n"
    )
    if scope == SCOPE2B_ID:
        task = scope2b_prompt()
    last: Exception | None = None
    last_category = "No response"
    for attempt in range(2):
        addition: str | None = None
        try:
            addition = call_model(task)
            validate_addition(role, addition, execute=True, scope=scope)
            before, after = expected_source(root, role, addition, scope=scope)
            # The trusted model job sets the flag; local unit tests can
            # exercise the older pure AST contract without a Ruff binary.
            if os.environ.get("GASLUX_FACTORY_RUFF_ENFORCE") == "true":
                if any(len(line) > 100 for line in after.decode().splitlines()):
                    raise ValueError(
                        "Generated candidate exceeds Ruff E501 (100 columns)"
                    )
            evidence_dir.mkdir(parents=True, exist_ok=True)
            data = addition.rstrip().encode() + b"\n"
            (evidence_dir / "addition.py").write_bytes(data)
            report = {
                "role": role, "base": base, "task": objective, "target": source,
                "scope": scope,
                "model": MODEL, "model_digest": MODEL_DIGEST,
                "source_sha256": sha256(before), "candidate_sha256": sha256(after),
                "addition_sha256": sha256(data),
            }
            if scope == SCOPE2B_ID:
                report.update({
                    "issue": SCOPE2B_ISSUE, "gate": SCOPE2B_GATE,
                    "platform": SCOPE2B_PLATFORM,
                })
            (evidence_dir / "report.json").write_text(
                json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            return
        except (ValueError, KeyError, SyntaxError, OSError) as error:
            last = error
            last_category = rejection_category(addition, error)
            print(f"Qwen attempt {attempt + 1}/2 rejected: {last_category}",
                  file=sys.stderr)
            if scope == SCOPE2B_ID:
                # No lifecycle 'comprehension allowed' hint for the stricter
                # pin-comparison task, which requires no iteration at all.
                task = scope2b_prompt(last_category)
            else:
                task += (
                    f"\nPrior attempt rejected: {last_category}. "
                    "Correct the rejected construct; never use a standalone for/while "
                    "statement. A side-effect-free list comprehension is allowed. "
                    "Keep all lines at most 100 columns, use canonical Ruff "
                    "formatting for tuples and dicts, and keep gate names exact. "
                    "Return only the exact scoped Python function in JSON addition.\n"
                )
    raise RuntimeError(
        f"Isolated Qwen proposal failed acceptance ({last_category}): {last}"
    )



def safe_forward_draft_base(root: Path, role: str, old: str, current: str) -> bool:
    """Only a forward-only unchanged feature source+test may reuse model evidence.

    This does NOT grant auto-merge: the result is always a Draft PR, and the
    model's old-base product tests are never presented as live-base CI.
    """
    if role not in TASKS or not SHA.fullmatch(old) or not SHA.fullmatch(current):
        return False
    if old == current:
        return True
    ancestor = subprocess.run(
        ["git", "-C", str(root), "merge-base", "--is-ancestor", old, current],
        check=False, capture_output=True, timeout=20,
    )
    if ancestor.returncode != 0:
        return False
    source, test, _ = TASKS[role]
    for path in (source, "auto_tests/tests/" + test):
        try:
            original = subprocess.check_output(
                ["git", "-C", str(root), "show", old + ":" + path],
                timeout=20,
            )
            now = subprocess.check_output(
                ["git", "-C", str(root), "show", current + ":" + path],
                timeout=20,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False
        if original != now:
            return False
    return True

def create_successor_ref(root: Path, role: str, base: str, *, scope="lifecycle") -> None:
    """Create an absent ref only; an existing ref is never overwritten."""
    branch = (supervised_branch(role, base, scope) if scope in SUPERVISED_SCOPES
              else origin_branch(role, base))
    ref = "refs/heads/" + branch
    # Empty expected value is a compare-and-create lease, NOT permission
    # to replace an existing ref, even if that update is fast-forward.
    result = subprocess.run(
        ["git", "-C", str(root), "push", "--porcelain",
         f"--force-with-lease={ref}:", "origin", f"HEAD:{ref}"],
        check=True, capture_output=True, text=True, timeout=60,
    )
    # Git can report success for an already-identical ref. Require actual
    # creation, not an up-to-date no-op, before attempting PR publication.
    statuses = [line.split("\t") for line in result.stdout.splitlines()
                if "\t" in line]
    if (len(statuses) != 1 or len(statuses[0]) != 3
            or statuses[0][0] != "*"
            or statuses[0][1].split(":")[-1] != ref
            or statuses[0][2] != "[new branch]"):
        raise RuntimeError("Successor ref was not exclusively created")


def publish(root: Path, evidence_dir: Path, role: str, base: str, *, scope: str = "lifecycle",
            repair_pr=None, repair_head=None) -> None:
    if os.getenv("GASLUX_AUTONOMY_PAUSED", "").strip().lower() == "true":
        raise RuntimeError("GASLUX_AUTONOMY_PAUSED: model Draft publisher blocked")
    if os.getenv("GITHUB_REPOSITORY") != REPO or os.getenv("GITHUB_REF") != "refs/heads/main":
        raise ValueError("Only trusted default-branch Actions may publish")
    # Static-only checks: never execute model text in a token-bearing job.
    is_repair = repair_identity(repair_pr, repair_head)
    verified = verify(root, evidence_dir, role, base, execute=False, scope=scope,
                      repair_pr=repair_pr, repair_head=repair_head)
    is_opencode = verified.get("composition") == "opencode-python-v1"
    is_supervised = scope in SUPERVISED_SCOPES
    if is_repair or is_supervised:
        # Recheck with the workflow token, not the publication App identity.
        read_token = os.environ.get("GASLUX_REPAIR_READ_TOKEN")
        publish_token = os.environ.get("GH_TOKEN")
        if not read_token or not publish_token:
            raise RuntimeError("Repair provenance token missing")
        try:
            os.environ["GH_TOKEN"] = read_token
            picked = (supervised_scope_plan(root, base, scope, requested_role=role) if is_supervised
                      else repair_plan(root, base, number=repair_pr, head=repair_head))
        finally:
            os.environ["GH_TOKEN"] = publish_token
        if not picked or picked["role"] != role:
            raise RuntimeError("Repair candidate no longer eligible")
    git(root, "fetch", "origin", "refs/heads/dev:refs/remotes/origin/dev")
    live = git(root, "rev-parse", "refs/remotes/origin/dev")
    if ((is_repair or is_supervised or is_opencode) and live != base) or not safe_forward_draft_base(root, role, base, live):
        print(json.dumps({"status": "stale_or_relevant_dev_change", "role": role}))
        return
    if scope == SCOPE2B_ID:
        # The source and acceptance test are unchanged on a forward-only
        # rebase; also reject an unrelated change to the pinned release.
        # Validate CURRENT live-dev metadata, not the old artifact checkout.
        live_release = subprocess.check_output(
            ["git", "-C", str(root), "show", f"{live}:release-config.json"],
            text=True, timeout=20,
        )
        release = json.loads(live_release)
        if type(release) is not dict or type(release.get("distributions")) is not list:
            raise ValueError("Unexpected live dev release descriptor")
        mint = [x for x in release["distributions"]
                if type(x) is dict and x.get("id") == "mint"]
        if (len(mint) != 1 or any(type(mint[0].get(k)) is not type(v) or
                                  mint[0].get(k) != v for k, v in SCOPE2B_PINS.items())):
            raise ValueError("Mint release pins drifted; regenerate under new review")
        branch = scope2b_branch(base)
    elif is_supervised:
        branch = supervised_branch(role, base, scope)
    else:
        branch = origin_branch(role, base)
    addition = (evidence_dir / "addition.py").read_text(encoding="utf-8")
    # Safe forward-only changes are included by ancestry, but this review PR
    # is still always Draft. No model text runs with publication credentials.
    git(root, "checkout", "-b", branch, live)
    _, proposed = expected_source(root, role, addition, scope=scope,
                                  formatted_repair=is_repair or is_opencode)
    target = scope_target(role, scope)
    (root / target).write_bytes(proposed)
    if git(root, "diff", "--name-only") != target:
        raise ValueError("Unexpected changed product path")
    subprocess.run(["git", "-C", str(root), "diff", "--check"], check=True)
    git(root, "add", "--", target)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "github-actions[bot]"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], check=True)
    commit_subject = (f"feat({role}): check pinned Mint 22.3 ISO descriptor"
                      if scope == SCOPE2B_ID else
                      f"feat({role}): isolated lifecycle evidence proposal")
    if is_supervised:
        commit_subject = (f"test({role}): persist lifecycle evidence truth-table regression"
                          if scope == SUPERVISED_TEST_SCOPE else
                          f"feat({role}): compare pinned release descriptor without authorization")
    subprocess.run(["git", "-C", str(root), "commit", "-m", commit_subject], check=True)
    # No implicit token is available in any model-inference or test runner.
    subprocess.run(["gh", "auth", "setup-git"], check=True)
    if is_repair or is_supervised or is_opencode:
        create_successor_ref(root, role, base, scope=scope)
    else:
        subprocess.run(["git", "-C", str(root), "push", "origin", f"HEAD:refs/heads/{branch}"], check=True)
    body = (f"Unprivileged Qwen3.5 9B proposal for {role}, pinned base {base}.\n\n"
            "Pure read-only lifecycle evidence helper appended to real backend source. "
            "Static AST scope and independent isolated acceptance checked; the PR is a "
            "**Draft**. Requires backend owner, independent Safety review, full "
            "Windows/Linux VM acceptance and normal CI. **No auto-merge permission; "
            "no installed guest, dual boot, uninstall, disk writer or release proof.**")
    if scope == SCOPE2B_ID:
        body = (
            f"Qwen 3.5 9B task scoped by trusted main for issue #{SCOPE2B_ISSUE}; "
            f"dev base {base}; platform {SCOPE2B_PLATFORM}; gate {SCOPE2B_GATE}.\n\n"
            "Adds a **read-only pinned ISO descriptor match**, not cryptographic "
            "origin validation. Source authenticity remains UNVERIFIED even "
            "when all declared fields match. No disk/boot/installation authority. "
            "Independent AST/functional checks and product regressions required. "
            "This PR must remain Draft pending backend Safety, normal CI and "
            "separate Windows/Linux VM acceptance. Never auto-merge or release."
        )
    title = (f"feat(mint): pinned ISO descriptor preflight from task #{SCOPE2B_ISSUE}"
             if scope == SCOPE2B_ID else
             f"feat({role}): autonomous lifecycle evidence proposal")
    if is_repair:
        title = f"fix({role}): refresh stale lifecycle candidate #{repair_pr}"
        body = (
            f"Trusted deterministic successor of #{repair_pr}, old HEAD {repair_head}, "
            f"current dev {base}. Fixed non-writer lifecycle contract; no new model "
            "inference or inherited CI/approval. Fresh regression checks required. "
            "Original PR retained for evidence; no automatic merge, installation or release."
        )
    if scope == SUPERVISED_TEST_SCOPE:
        title = f"test({role}): persist lifecycle helper regression"
        body = (
            f"Autonomously discovered missing persistent regression on dev {base}. "
            "Test-only canonical proposal; 256 truth-table combinations, non-boolean "
            "and absent evidence; protected flags remain false. Existing product "
            "suite passed in isolated runner. No new inference, product modification, "
            "independent review attestation, merge, VM or release authority."
        )
    if scope == SUPERVISED_MEDIA_SCOPE:
        title = f"feat({role}): compare pinned release descriptor"
        body = (
            f"Autonomous read-only product scope selected from missing descriptor helper on dev {base}. "
            "Exact trusted pins, strict scalar types, no download, no signature or authenticity proof. "
            "Negative fixtures and existing backend regression suite passed; separate review required. "
            "No merge, installation, VM writer or release authority."
        )
    subprocess.run(["gh", "pr", "create", "--repo", REPO, "--draft", "--base", "dev",
                    "--head", branch, "--title", title, "--body", body], check=True)


def vm_acceptance_configured() -> bool:
    """Return True only when independent VM acceptance observer/workflow IDs are set."""
    observer = os.getenv("GASLUX_VM_OBSERVER_ID", "")
    workflow = os.getenv("GASLUX_VM_ACCEPTANCE_WORKFLOW_ID", "")
    return all(re.fullmatch(r"[1-9][0-9]{0,18}", value) for value in (observer, workflow))


def main() -> None:
    cli = argparse.ArgumentParser()
    cli.add_argument("action", choices=("plan", "generate", "verify", "publish"))
    cli.add_argument("--repo", type=Path, required=True)
    cli.add_argument("--evidence", type=Path, default=Path("evidence/feature-factory"))
    cli.add_argument("--role", choices=tuple(TASKS))
    cli.add_argument("--scope", choices=("lifecycle", SCOPE2B_ID, *SUPERVISED_SCOPES), default="lifecycle")
    cli.add_argument("--base")
    cli.add_argument("--enable-stale-repair", action="store_true")
    cli.add_argument("--enable-supervised-tests", action="store_true")
    cli.add_argument("--repair-pr", type=int)
    cli.add_argument("--repair-head")
    args = cli.parse_args()
    root = args.repo.resolve(strict=True)
    if args.action == "plan":
        row = plan(root)
        if args.enable_stale_repair and row["status"] == "blocked":
            row = repair_plan(root, row["base"]) or row
        if args.enable_supervised_tests and row["status"] == "blocked":
            row = (supervised_test_plan(root, row["base"])
                   or (supervised_scope_plan(root, row["base"], SUPERVISED_MEDIA_SCOPE)
                       if vm_acceptance_configured() else None)
                   or row)
        print(json.dumps(row, sort_keys=True))
        return
    if not args.role or not args.base:
        cli.error("Pinned role/base SHA required")
    if args.action == "generate":
        if repair_identity(args.repair_pr, args.repair_head):
            if args.scope != "lifecycle":
                cli.error("Invalid repair scope")
            generate_repair(root, args.evidence, args.role, args.base, args.repair_pr, args.repair_head)
        elif args.scope in SUPERVISED_SCOPES:
            generate_supervised_test(root, args.evidence, args.role, args.base, scope=args.scope)
        else:
            generate(root, args.evidence, args.role, args.base, scope=args.scope)
    elif args.action == "verify":
        print(json.dumps(verify(root, args.evidence, args.role, args.base,
                                execute=True, scope=args.scope, repair_pr=args.repair_pr,
                                repair_head=args.repair_head), sort_keys=True))
    else:
        publish(root, args.evidence, args.role, args.base, scope=args.scope,
                repair_pr=args.repair_pr, repair_head=args.repair_head)


if __name__ == "__main__":
    main()
