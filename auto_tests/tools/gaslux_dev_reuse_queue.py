"""Discover immutable, same-repository read-only replays from existing PRs."""

import ast

from gaslux_agent_integrate import REPO, SHA
from gaslux_history_ast import blob_bytes


CAPABILITIES = "assets/live/gaslux_distribution_capabilities.py"
CAPABILITY_TESTS = "auto_tests/tests/test_distribution_capabilities.py"
CAPABILITY_SCOPE = {CAPABILITIES, CAPABILITY_TESTS}
OWNER_ID = 156089838
REGULAR_BLOB = ("100644", "blob")
MAX_SOURCE_PRS = 30


def diagnostics_only(before, after):
    """Preserve the dispatch code and limit new diagnostics to pure operations."""
    boundary = b"\ndef assess_mint_lifecycle("
    prefix, found, _ = before.partition(boundary)
    if not found or not after.startswith(prefix + b"\n"):
        return False
    declarations = ast.parse(after[len(prefix):]).body
    functions = {item.name for item in declarations if isinstance(item, ast.FunctionDef)}
    constants = {"_LIFECYCLE_GATES", "_SUPPORTED_DISTRIBUTIONS"}
    calls = {"type", "sorted", "CapabilityError", "frozenset"} | functions
    declared = set()
    for item in declarations:
        if isinstance(item, ast.Assign):
            if (len(item.targets) != 1 or not isinstance(item.targets[0], ast.Name)
                    or item.targets[0].id not in constants or item.targets[0].id in declared):
                return False
            declared.add(item.targets[0].id)
            value = item.value
            if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                    and value.func.id == "frozenset" and len(value.args) == 1 and not value.keywords):
                value = value.args[0]
            if (not isinstance(value, (ast.Tuple, ast.Set)) or not value.elts
                    or any(not isinstance(node, ast.Constant) or type(node.value) is not str for node in value.elts)):
                return False
            continue
        if (not isinstance(item, ast.FunctionDef) or item.decorator_list or item.args.defaults
                or any(default is not None for default in item.args.kw_defaults)
                or item.name in declared or item.name in {"CapabilityError", "type", "sorted", "frozenset", "validate_capabilities"}
                or "__" in item.name):
            return False
        declared.add(item.name)
        if any(isinstance(node, (ast.Import, ast.ImportFrom, ast.Lambda, ast.ClassDef, ast.Global,
                                 ast.Nonlocal, ast.With, ast.Try, ast.Await, ast.Yield, ast.YieldFrom))
               or isinstance(node, ast.Name) and "__" in node.id
               or isinstance(node, ast.Attribute) and (node.attr != "get" or not isinstance(node.value, ast.Name)
                                                        or node.value.id not in {"candidate", "evidence"})
               or isinstance(node, ast.Call) and not (isinstance(node.func, ast.Name) and node.func.id in calls
                                                       or isinstance(node.func, ast.Attribute))
               for node in ast.walk(item)):
            return False
        for node in ast.walk(item):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (isinstance(key, ast.Constant)
                            and key.value in {"installationAuthorized", "releaseEligible", "sourceAuthenticityVerified"}
                            and (not isinstance(value, ast.Constant) or value.value is not False)):
                        return False
    return bool(functions) and "assess_mint_lifecycle" in functions and "match_mint_223_iso_descriptor" in functions


def discover(base, live, prs, api, read_tree):
    """Return compatible diagnostic work, independent of PR text and branch names."""
    sources = [pr for pr in prs if (pr.get("user") or {}).get("id") == OWNER_ID
               and (pr.get("head", {}).get("repo") or {}).get("full_name") == REPO]
    for pr in sorted(sources, key=lambda row: row["number"], reverse=True)[:MAX_SOURCE_PRS]:
        head = pr["head"]["sha"]
        number = pr["number"]
        if not SHA.fullmatch(head) or type(number) is not int or number <= 0 or head == base:
            continue
        files = api("GET", f"/pulls/{number}/files?per_page=3")
        if len(files) != 2 or {row["filename"] for row in files} != CAPABILITY_SCOPE:
            continue
        comparison = api("GET", f"/compare/{base}...{head}")
        ancestor = comparison["merge_base_commit"]["sha"]
        if (not SHA.fullmatch(ancestor) or comparison["ahead_by"] < 1
                or {row["filename"] for row in comparison["files"]} != CAPABILITY_SCOPE):
            continue
        origin, source = read_tree(ancestor), read_tree(head)
        license_blob = live.get("LICENSE")
        if not license_blob or license_blob != origin.get("LICENSE") or license_blob != source.get("LICENSE"):
            continue
        original = {path: origin.get(path) for path in CAPABILITY_SCOPE}
        changes = {path: source.get(path) for path in CAPABILITY_SCOPE}
        if any(blob is None or blob[:2] != REGULAR_BLOB or not SHA.fullmatch(blob[2])
               for blob in (*original.values(), *changes.values())):
            continue
        if any(live.get(path) not in (original[path], changes[path]) for path in CAPABILITY_SCOPE):
            continue

        def contents(blob):
            sha = blob[2]
            return blob_bytes(sha, api("GET", f"/git/blobs/{sha}"))

        try:
            tests_before, tests_after = contents(original[CAPABILITY_TESTS]), contents(changes[CAPABILITY_TESTS])
            if (not tests_after.startswith(tests_before.rstrip(b"\n") + b"\n")
                    or not diagnostics_only(contents(original[CAPABILITIES]), contents(changes[CAPABILITIES]))):
                continue
        except (ValueError, SyntaxError):
            continue
        yield (f"pr-{number}-{head}", number, head), original, changes
