"""Discover immutable, same-repository non-writer replays from existing PRs."""

import ast
import re

import gaslux_conflict_resolver as resolver
from gaslux_agent_integrate import REPO, SHA
from gaslux_history_ast import blob_bytes


CAPABILITIES = "assets/live/gaslux_distribution_capabilities.py"
CAPABILITY_TESTS = "auto_tests/tests/test_distribution_capabilities.py"
CAPABILITY_SCOPE = {CAPABILITIES, CAPABILITY_TESTS}
TOOL_PATH = re.compile(r"auto_tests/tools/([a-z][a-z0-9_]{0,60})\.py\Z")
OWNER_ID = 156089838
REGULAR_BLOB = ("100644", "blob")
EXECUTABLE_BLOB = ("100755", "blob")
VALID_BLOBS = {REGULAR_BLOB, EXECUTABLE_BLOB}
MAX_SOURCE_PRS = 100
MAX_GENERAL_FILES = 20
GENERAL_ALLOW_RE = (
    re.compile(r"Installation/[A-Za-z0-9_.-]{1,80}\.cs\Z"),
    re.compile(r"Scripts/(?:modules/)?[A-Za-z0-9_.-]{1,80}\.(?:ps1|psm1)\Z"),
    re.compile(r"Libertix\.Tests/[A-Za-z0-9_.-]{1,80}\.cs\Z"),
    re.compile(r"PowerShell\.Tests/[A-Za-z0-9_.-]{1,80}\.ps1\Z"),
    re.compile(r"assets/live/(?:gaslux|libertix)[A-Za-z0-9_.-]{1,80}\.(?:py|sh)\Z"),
    re.compile(r"auto_tests/(?:tests/)?test_[A-Za-z0-9_]{1,80}\.py\Z"),
    re.compile(r"auto_tests/tools/[A-Za-z0-9_.-]{1,80}\.(?:py|sh)\Z"),
    re.compile(r"docs/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:md|json)\Z"),
    re.compile(r"\.github/workflows/(?:gaslux-lab-media-probe|gaslux-dev-autonomy-ci)\.yml\Z"),
)
HOLD_MARKERS = (
    "SAFETY_DENIED",
    "BLOCKED_SAFETY",
    "DO_NOT_MERGE",
    "DO_NOT_CLOSE",
    "DO NOT CLOSE",
    "SAFETY HOLD",
    "SECURITY HOLD",
)
REJECT_MARKERS = (
    "NEG_CONTROL",
    "NEG-CONTROL",
    "NEGATIVE CONTROL",
    "NEGATIVE-CONTROL",
    "DELIBERATE TEST FAILURE",
    "DELIBERATE FAILURE",
    "REJECTED_EXPERIMENT",
    "REJECTED EXPERIMENT",
    "ABANDONED",
    "DO_NOT_REUSE",
    "DO NOT REUSE",
    "CLOSED_WITHOUT_MERGE",
)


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


def _general_safe_path(path):
    return resolver.is_allowed_path(path) and any(rx.fullmatch(path) for rx in GENERAL_ALLOW_RE)


def offline_fixture(paths):
    """Recognize a new standalone diagnostic and its same-name test."""
    if len(paths) != 2:
        return None
    for path in paths:
        match = TOOL_PATH.fullmatch(path)
        if match:
            name = match[1]
            if name.startswith("gaslux_"):
                return None
            for test in (f"auto_tests/test_{name}.py", f"auto_tests/tests/test_{name}.py"):
                if test in paths:
                    return test
    return None


def offline_python(path, raw, tool):
    """Check diagnostic/test dependencies and the operations exposed to CI."""
    module = ast.parse(raw)
    calls = {"all", "any", "bool", "dict", "enumerate", "int", "isinstance", "len", "list",
             "max", "min", "range", "set", "sorted", "str", "sum", "tuple", "type", "zip",
             "ValueError"}
    methods = {"add", "append", "compile", "deepcopy", "dumps", "fullmatch", "get", "is_file",
               "is_symlink", "items", "loads", "read_text", "sort", "strip"}
    imports = {"json", "re"}
    members = {"__future__": {"annotations"}, "pathlib": {"Path"}}
    if path != tool:
        stem = tool.rsplit("/", 1)[-1].removesuffix(".py")
        imports |= {"copy", "unittest"}
        members[f"auto_tests.tools.{stem}"] = None
        methods |= {"TestCase", "assertEqual", "assertFalse", "assertRaises", "assertTrue", "main"}
    nodes = list(ast.walk(module))
    for node in nodes:
        if isinstance(node, ast.Import) and any(name.name not in imports or name.asname for name in node.names):
            return False
        if isinstance(node, ast.ImportFrom):
            if node.level or node.module not in members:
                return False
            allowed = members[node.module]
            for name in node.names:
                if (name.asname or not name.name.isidentifier() or name.name.startswith("_")
                        or (allowed is not None and name.name not in allowed)):
                    return False
                calls.add(name.name)
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            calls.add(node.name)
        if isinstance(node, (ast.Global, ast.Nonlocal, ast.AsyncFunctionDef, ast.Lambda)):
            return False
        if isinstance(node, ast.Attribute) and node.attr not in methods:
            return False
        if isinstance(node, ast.Name) and (node.id in {"open", "eval", "exec", "compile", "getattr", "setattr",
                                                      "help", "breakpoint", "input",
                                                      "globals", "locals", "vars", "__builtins__", "__import__"}
                                            or (node.id.startswith("__") and node.id != "__name__")):
            return False
    return all(
        not isinstance(node, ast.Call) or isinstance(node.func, ast.Attribute)
        or (isinstance(node.func, ast.Name) and node.func.id in calls)
        for node in nodes
    )


def _has_blocking_marker(text):
    upper = str(text or "").upper()
    return any(marker in upper for marker in (*HOLD_MARKERS, *REJECT_MARKERS))


def _unobstructed_pr(pr, api):
    if pr.get("state") not in (None, "open"):
        return False
    if any(_has_blocking_marker(v) for v in (
        pr.get("title"),
        pr.get("body"),
        (pr.get("head") or {}).get("ref"),
    )):
        return False
    if pr.get("comments", 0) or pr.get("review_comments", 0):
        comments = api("GET", f"/issues/{pr['number']}/comments?per_page=100")
        if any(_has_blocking_marker(item.get("body")) for item in comments):
            return False
    reviews = api("GET", f"/pulls/{pr['number']}/reviews?per_page=20")
    if any(row.get("state") == "CHANGES_REQUESTED" for row in reviews):
        return False
    return True


def _replayable_paths(raw_paths, live):
    if raw_paths == CAPABILITY_SCOPE:
        return raw_paths, True
    if not raw_paths:
        return set(), False
    non_workflow = {p for p in raw_paths if not p.startswith(".github/workflows/")}
    if non_workflow and non_workflow != raw_paths:
        if any(p.startswith(".github/workflows/gaslux-agent-") for p in raw_paths):
            return set(), False
        if ".github/workflows/gaslux-dev-autonomy-ci.yml" not in live:
            return set(), False
        raw_paths = non_workflow
    return raw_paths, False


def discover(base, live, prs, api, read_tree):
    """Return compatible non-writer work, independent of PR text and branch names."""
    sources = [pr for pr in prs if pr.get("state", "open") == "open"
               and (pr.get("base") or {}).get("ref") != "main"
               and (pr.get("user") or {}).get("id") == OWNER_ID
               and (pr.get("head", {}).get("repo") or {}).get("full_name") == REPO
               and not str(pr.get("head", {}).get("ref", "")).startswith("bot/gaslux-")
               and not any(_has_blocking_marker(v) for v in (
                   pr.get("title"), pr.get("body"), pr.get("head", {}).get("ref")
               ))]
    open_by_head_ref = {
        (pr.get("head") or {}).get("ref"): pr
        for pr in prs
        if pr.get("state", "open") == "open" and (pr.get("head") or {}).get("ref")
    }
    for pr in sorted(sources, key=lambda row: row["number"], reverse=True)[:MAX_SOURCE_PRS]:
        try:
            head = pr["head"]["sha"]
            number = pr["number"]
            if not SHA.fullmatch(head) or type(number) is not int or number <= 0 or head == base:
                continue
            files = api("GET", f"/pulls/{number}/files?per_page={MAX_GENERAL_FILES + 2}")
            if not 1 <= len(files) <= MAX_GENERAL_FILES:
                continue
            raw_paths = {row["filename"] for row in files}
            paths, is_capability_scope = _replayable_paths(raw_paths, live)
            if not paths:
                continue
            fixture = offline_fixture(paths)
            if not is_capability_scope and not all(_general_safe_path(p) for p in paths):
                continue
            base_ref = (pr.get("base") or {}).get("ref")
            base_sha = (pr.get("base") or {}).get("sha", "")
            if base_ref not in (None, "dev", "main") and base_ref in open_by_head_ref:
                parent_sha = (open_by_head_ref[base_ref].get("head") or {}).get("sha", "")
                if SHA.fullmatch(parent_sha):
                    parent_rel = api("GET", f"/compare/{parent_sha}...{base}")
                    if parent_rel.get("status") not in ("ahead", "identical") or parent_rel.get("behind_by") != 0:
                        continue
            if base_ref not in (None, "dev") and SHA.fullmatch(base_sha):
                comparison = api("GET", f"/compare/{base_sha}...{head}")
                ancestor = comparison["merge_base_commit"]["sha"]
                if not SHA.fullmatch(ancestor) or comparison["ahead_by"] < 1:
                    continue
                origin_ref = base_sha
            else:
                comparison = api("GET", f"/compare/{base}...{head}")
                ancestor = comparison["merge_base_commit"]["sha"]
                if not SHA.fullmatch(ancestor) or comparison["ahead_by"] < 1:
                    continue
                if base_ref in (None, "dev") and {row["filename"] for row in comparison["files"]} != raw_paths:
                    continue
                origin_ref = ancestor if base_ref in (None, "dev") or not SHA.fullmatch(base_sha) else base_sha
            origin, source = read_tree(origin_ref), read_tree(head)
            license_blob = live.get("LICENSE")
            if not license_blob or license_blob != origin.get("LICENSE") or license_blob != source.get("LICENSE"):
                continue
            original = {path: origin.get(path) for path in paths}
            changes = {path: source.get(path) for path in paths}
            if is_capability_scope:
                if any(blob is None or blob[:2] != REGULAR_BLOB or not SHA.fullmatch(blob[2])
                       for blob in (*original.values(), *changes.values())):
                    continue
                if not _unobstructed_pr(pr, api):
                    continue
            else:
                if any(blob is None or blob[:2] not in VALID_BLOBS or not SHA.fullmatch(blob[2])
                       for blob in changes.values()):
                    continue
                if any(blob is not None and (blob[:2] not in VALID_BLOBS or not SHA.fullmatch(blob[2]))
                       for blob in original.values()):
                    continue
                if not _unobstructed_pr(pr, api):
                    continue

            def contents(blob):
                sha = blob[2]
                return blob_bytes(sha, api("GET", f"/git/blobs/{sha}"))

            if is_capability_scope:
                tests_before, tests_after = contents(original[CAPABILITY_TESTS]), contents(changes[CAPABILITY_TESTS])
                if (not tests_after.startswith(tests_before.rstrip(b"\n") + b"\n")
                        or not diagnostics_only(contents(original[CAPABILITIES]), contents(changes[CAPABILITIES]))):
                    continue
            else:
                if fixture and not any(original.values()):
                    tool = next(path for path in paths if path != fixture)
                    if not all(offline_python(path, contents(changes[path]), tool) for path in paths):
                        continue
                for path in sorted(paths):
                    resolver._validate_merged_bytes(path, contents(changes[path]))
            yield (f"pr-{number}-{head}", number, head), original, changes
        except (RuntimeError, ValueError, KeyError, OSError, SyntaxError, resolver.ConflictResolutionError):
            continue
