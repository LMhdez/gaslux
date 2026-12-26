"""Run exact-dev development tasks through the existing isolated OpenCode runtime."""

from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import importlib.machinery
import json
import math
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path
from urllib.request import Request, build_opener

import gaslux_conflict_resolver as resolver
import gaslux_opencode_dev_workspace as workspace
import gaslux_opencode_isolated_runtime as runtime
import gaslux_opencode_iterative as iterative
import gaslux_opencode_parent_boundary as boundary
import gaslux_opencode_product_shadow as shadow
import gaslux_opencode_providers as providers
import gaslux_opencode_trial as trial
import gaslux_opencode_workspace as broker

MAX_TEST_REQUEST = 256 * 1024
MAX_TEST_SECONDS = 30
MAX_CLOUD_SECONDS = 500
MAX_CLOUD_ATTEMPTS = 8  # bounded selected routes; global 500s deadline is unchanged
MAX_CLOUD_SESSION = 190
# Observed slow run: 768 tokens / 234.239s = 3.28 tok/s.
# A 1536-token code call needs about 468s plus observed prompt evaluation.
# Keep a separate bounded session budget; do not extend the hosted job limit.
MAX_LOCAL_SESSION = 660
MAX_LOCAL_FIRST_SESSION = 690
MAX_LOCAL_CALL = 560
MAX_REGISTERED_TEST_SESSION = 820
MAX_REGISTERED_TEST_CALL = 650  # existing Ollama route limit; global budget is unchanged
MAX_LOCAL_WARMUP = 90
MAX_LOCAL_SECONDS = MAX_LOCAL_FIRST_SESSION + 2 * MAX_LOCAL_SESSION + 90


def _runtime_stdlib_module_spec(name):
    parts = name.split(".")
    if (not name or parts[0] not in sys.stdlib_module_names
            or any(not part.isidentifier() for part in parts)):
        return None
    roots = []
    for root_path in (
        sysconfig.get_path("stdlib"),
        sysconfig.get_path("platstdlib"),
        sysconfig.get_config_var("DESTSHARED"),
    ):
        if root_path:
            try:
                roots.append(Path(root_path).resolve())
            except (OSError, RuntimeError, ValueError):
                continue
    if not roots:
        return None

    def is_stdlib_path(path):
        try:
            candidate = Path(path).resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        for root in roots:
            try:
                candidate.relative_to(root)
            except (OSError, RuntimeError, ValueError):
                continue
            return True
        return False

    search_path = sys.path
    for index in range(len(parts)):
        fullname = ".".join(parts[:index + 1])
        try:
            spec = importlib.machinery.BuiltinImporter.find_spec(fullname)
            if spec is None:
                spec = importlib.machinery.FrozenImporter.find_spec(fullname)
            if spec is None:
                spec = importlib.machinery.PathFinder.find_spec(fullname, search_path)
        except (ImportError, OSError, RuntimeError, ValueError):
            return None
        if spec is None:
            return None
        if spec.origin in {"built-in", "frozen"}:
            if index < len(parts) - 1:
                search_path = spec.submodule_search_locations
                if not search_path:
                    return None
            continue
        if spec.origin:
            if not is_stdlib_path(spec.origin):
                return None
        else:
            locations = spec.submodule_search_locations
            if not locations or any(not is_stdlib_path(path) for path in locations):
                return None
        if index < len(parts) - 1:
            search_path = spec.submodule_search_locations
            if not search_path:
                return None
    return spec


def _runtime_stdlib_module_available(name):
    return _runtime_stdlib_module_spec(name) is not None


def _source_exports_name(source, name):
    if name == "*":
        return False
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False

    def target_names(target):
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            return set().union(*(target_names(item) for item in target.elts))
        if isinstance(target, ast.Starred):
            return target_names(target.value)
        return set()

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return True
        elif isinstance(node, ast.Assign):
            if any(name in target_names(target) for target in node.targets):
                return True
        elif isinstance(node, ast.AnnAssign):
            if name in target_names(node.target):
                return True
        elif isinstance(node, ast.Import):
            if any((alias.asname or alias.name.split(".", 1)[0]) == name
                   for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name != "*" and (alias.asname or alias.name) == name
                   for alias in node.names):
                return True
    return False


def _loaded_stdlib_module_exports_name(name, spec, member):
    module = sys.modules.get(name)
    if type(module) is not type(sys):
        return False
    loaded_spec = module.__dict__.get("__spec__")
    return (
        loaded_spec is not None
        and loaded_spec.origin == spec.origin
        and member in module.__dict__
    )


def _runtime_stdlib_module_exports_name(module_name, member):
    if member == "*" or not member.isidentifier():
        return False
    spec = _runtime_stdlib_module_spec(module_name)
    if spec is None:
        return False
    if _loaded_stdlib_module_exports_name(module_name, spec, member):
        return True
    if _runtime_stdlib_module_available(module_name + "." + member):
        return True
    if spec.origin in {"built-in", "frozen"}:
        return False
    if not spec.origin or not spec.origin.endswith(".py"):
        return False
    source_path = Path(spec.origin)
    try:
        if (source_path.is_symlink() or not source_path.is_file()
                or source_path.stat().st_size > workspace.MAX_TASK):
            return False
        source = broker.read_bounded(source_path, workspace.MAX_TASK).decode("utf-8")
    except (OSError, RuntimeError, UnicodeDecodeError, ValueError):
        return False
    return _source_exports_name(source, member)


PROMPT = (
    "Load gaslux-history-reuse with the skill tool, then inspect the real exact-dev task. "
    "Use the complete editable preimages and SHA values returned by inspect_task; do not reread them. "
    "Use the supplied upstream excerpt; read additional source only when essential. "
    "Run_tests before editing. Do not spend extra calls repeating known context. "
    "Make the smallest in-scope change with exact current SHAs; use replace_candidates "
    "to batch related files rather than separate calls. "
    "Use stdlib unittest assertions against actual behavior and disposable fixtures. "
    "For a new file, use its empty preimage and empty before. "
    "When tests return RED, fix the candidate and rerun them; finish only after PASS. "
    "No unrelated edits, shell, external services, physical disks, authority changes or publishing."
)


REGISTERED_CLOUD_PROMPT = (
    "Load gaslux-history-reuse once. Inspect the exact-dev task once. Run the required baseline tests. "
    "Implement the registered helper, the minimal consumer wiring and concise behavioral tests in one "
    "replace_candidates batch using the supplied file identities and unique preimages. "
    "No whole-file replacement of the existing consumer, additional reads, searches, plans or prose "
    "unless essential to resolve an actual tool error. Run the tests on the edited revision. "
    "If RED, make only the required scoped repair and rerun tests. Finish after PASS. "
    "Use the supplied task contract and upstream excerpt; preserve all authority and refusal gates. "
    "No shell, external services, physical disks, authority changes or publishing."
)


LOCAL_PROMPT = (
    "Load gaslux-history-reuse. Call inspect_task once for numbered files, versions, source and baseline. "
    "Use stage_file for one small edit at a time, following the pending order. "
    "Call the next tool directly; do not generate a plan, explanation or duplicate source text. "
    "Each edit needs only file number, current version, unique before text and replacement. "
    "For a new file before is empty. Do not copy entire existing files. "
    "Implement the adapter, wire its actual consumer, then add concise unittest behavior checks. "
    "The broker runs the full candidate tests automatically after all files are staged. "
    "Repair RED with a small edit; finish immediately on PASS. "
    "Read/search only for missing context. Never claim authority or disk writes."
)


def local_import_references(source, target):
    """Bind bounded local Python modules without importing or executing them."""
    references = {}
    pending = [target]
    while pending:
        path = pending.pop()
        if path in references:
            continue
        if len(references) >= 64:
            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
        file = source / path
        if (file.is_symlink() or not file.is_file()
                or file.stat().st_size > workspace.MAX_FILE):
            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
        raw = broker.read_bounded(file, workspace.MAX_FILE)
        if (
            sum(len(text.encode("utf-8")) for text in references.values()) + len(raw)
            > workspace.MAX_TASK // 2
        ):
            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
        text = raw.decode("utf-8")
        references[path] = text
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Import):
                imports = [(alias.name, ()) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level or not node.module:
                    raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
                imports = [(node.module, tuple(alias.name for alias in node.names))]
            else:
                continue
            for name, imported_names in imports:
                root = name.split(".", 1)[0]
                candidates = [source / (root + ".py"), source / "assets/live" / (root + ".py")]
                packages = [source / root, source / "assets/live" / root]
                found = [item for item in candidates if item.exists() or item.is_symlink()]
                if any(item.exists() or item.is_symlink() for item in packages):
                    raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
                if found:
                    if len(found) != 1 or "." in name:
                        raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
                    dependency = found[0].relative_to(source).as_posix()
                    if not resolver.is_allowed_path(dependency):
                        raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
                    if imported_names:
                        try:
                            dependency_source = broker.read_bounded(
                                found[0], workspace.MAX_FILE
                            ).decode("utf-8")
                        except (OSError, UnicodeDecodeError, ValueError):
                            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE") from None
                        if not all(
                            _source_exports_name(dependency_source, member)
                            for member in imported_names
                        ):
                            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
                    pending.append(dependency)
                elif (
                    not _runtime_stdlib_module_available(name)
                    or any(
                        not _runtime_stdlib_module_exports_name(name, member)
                        for member in imported_names
                    )
                ):
                    raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
    return references


def prepare_task(gap, base, source, upstream):
    target, test = gap["target_path"], gap["test_path"]
    # Keep test-only inventory tasks from editing the product or any existing
    # test. Capability tasks receive only their exact inventoried paths.
    editable = {test}
    if gap["kind"] == "missing_distro_capability":
        editable.update((gap["expected_module"], target))
    if not all(
        resolver.is_allowed_path(path) and path.endswith(".py") for path in editable | {target}
    ):
        raise ValueError("TASK_PATH_SCOPE")
    paths = editable | {target}
    target_file = source / target
    references = {}
    if target_file.is_file():
        references = local_import_references(source, target)
        paths.update(references)
    stem = Path(target).stem.removeprefix("gaslux_")
    tests = sorted((source / "auto_tests/tests").glob(
        "test_" + stem.split("_")[0] + "*preflight*.py"
    ))[:3]
    related_tests = [path.relative_to(source).as_posix() for path in tests]
    paths.update(related_tests)
    for path in sorted(paths):
        if path in references:
            continue
        item = source / path
        if item.is_file() and item.stat().st_size <= workspace.MAX_FILE:
            references[path] = broker.read_bounded(item, workspace.MAX_FILE).decode("utf-8")
        elif path == target or (path in editable and item.exists()):
            raise ValueError("TASK_TARGET_UNAVAILABLE")
    task = {
        "id": gap["id"],
        "kind": gap["kind"],
        "roles": gap["roles"],
        "base": base,
        "target": target,
        "test": test,
        "editable": sorted(editable),
        "related_tests": related_tests,
        "instructions": (
            "Add missing behavioral coverage. Use preselected related tests to avoid duplication."
            if gap["kind"] == "missing_behavioral_test"
            else "Adapt read-only upstream behavior. Add and wire the module and test it. "
            "Preserve failure handling and authority checks. "
            "No disk, firmware, bootloader or installer writes."
        ),
    }
    import gaslux_functional_contracts as functional

    row = functional.SPECS.get(gap["id"])
    if row:
        task["instructions"] = functional.instructions(row) + functional.adapter_hint(row) + "\n" + functional.ADAPTER_SYNTAX
    if upstream:
        identifier = f"upstream:{upstream['repository']}@{upstream['commit']}:{upstream['path']}"
        task["upstream"] = {"file": identifier, "license": upstream["license"]["spdx"]}
        references[identifier] = upstream["bytes"].decode("utf-8", errors="replace")
    # This is data for the already admitted scope, never a grant to expand it.
    # Bind the mission to exact dependency bytes before spending model quota.
    if target not in references:
        raise ValueError("TASK_TARGET_UNAVAILABLE")
    independent = row is not None or gap["id"] == "q4os-calamares-integration"
    task["contract"] = {
        "objective_field": "instructions",
        "objective_sha256": workspace.digest(task["instructions"]),
        "ready": {"base": base, "dependencies": {
            path: workspace.digest(text) for path, text in sorted(references.items())
        }, "editable": task["editable"]},
        "done": ["all admitted files coordinated", "behavioral tests pass on extracted bytes",
                 "independent scope and functional contracts pass",
                 "Safety and Integrator required"],
        "acceptance": {"test": test,
                       "command": ["/usr/bin/python3", "-B", "-m", "unittest", "-v", test],
                       "minimum_cases": 5 if independent else 1,
                       "independent_contract": gap["id"] if independent else None},
        "guardrails": ["read-only product diagnostics", "no physical disk or boot writes",
                       "no release authority", "validators and publication outside agent scope"],
    }
    for path in paths - editable:
        if Path(path).name.startswith("gaslux_") and path not in references:
            raise ValueError("TASK_DEPENDENCY_UNAVAILABLE")
    return {"task": task, "references": references}


def measured(report, key, function, *args, **kwargs):
    """Charge deterministic validation separately, including failed checks."""
    started = time.monotonic()
    try:
        return function(*args, **kwargs)
    finally:
        report[key] = round(report.get(key, 0) + time.monotonic() - started, 3)


def local_session_budget(stage, remaining, measurements):
    """Adapt within existing ceilings using measured decoding, not model size.

    Short warmup is conservative; later real calls refine its estimate.
    No telemetry may enlarge the reviewed session, call or job ceilings.
    """
    import gaslux_functional_contracts as functional
    import gaslux_opencode_native_dev as native

    ceiling = MAX_LOCAL_FIRST_SESSION if stage["stage"] == 1 else MAX_LOCAL_SESSION
    call = MAX_LOCAL_CALL
    if stage.get("controller_test") and stage["id"] in functional.SPECS:
        ceiling, call = MAX_REGISTERED_TEST_SESSION, MAX_REGISTERED_TEST_CALL
    samples = []
    prompt_seconds = []
    for row in measurements[-8:]:
        if type(row) is not dict:
            continue
        count, milliseconds = row.get("completion_tokens"), row.get("predicted_ms")
        prompt = row.get("prompt_ms")
        if (type(prompt) in (int, float) and math.isfinite(prompt)
                and 0 <= prompt <= 10**7):
            prompt_seconds.append(prompt / 1000)
        if (type(count) is int and count >= 4 and type(milliseconds) in (int, float)
                and math.isfinite(milliseconds) and 0 < milliseconds <= 10**7):
            samples.append(milliseconds / (1000 * count))
    estimate = ceiling
    if samples:
        # Consumer wiring is two short edits; helpers/tests use the full output cap.
        tokens = (512 if stage["stage"] == 2 and native.controlled_stages(stage)
                  else native.stage_output(stage))
        estimate = max(120, math.ceil(tokens * max(samples) * 1.25
                                     + sum(prompt_seconds) + 90))
    session = min(ceiling, remaining, estimate)
    return {"session_seconds": session, "call_seconds": min(call, session),
            "basis": "measured_decode" if samples else "bounded_default"}


def execution_metrics(report):
    """Summarize controller observations without claiming missing usage is zero."""
    attempts = [item for stage in report.get("stages", []) for item in stage["attempts"]]
    sessions = [item for item in attempts if item.get("origin") == "native"]
    if not attempts:
        sessions = [report] if "proxy_diagnostics" in report else []
    diagnostics = [item.get("proxy_diagnostics", {}) for item in sessions]
    usage = [row for item in diagnostics for row in item.get("token_usage", [])]
    component_keys = ("system", "developer", "user", "assistant", "tool",
                      "tools", "other", "total")
    component_totals = {side: dict.fromkeys(component_keys, 0)
                        for side in ("validated", "forwarded")}
    measured_component_requests = 0
    complete_components = bool(sessions)
    for item, diagnostic in zip(sessions, diagnostics):
        receipt = item.get("proxy")
        count = receipt.get("forwarded") if type(receipt) is dict else None
        rows = diagnostic.get("request_components") if type(diagnostic) is dict else None
        if (type(count) is not int or count < 0 or type(rows) is not list
                or len(rows) != count):
            complete_components = False
            continue
        for row in rows:
            if type(row) is not dict:
                complete_components = False
                continue
            counts = {}
            for side in ("validated", "forwarded"):
                values = row.get(side)
                if type(values) is not dict or set(values) != set(component_keys):
                    complete_components = False
                    break
                if (any(type(values[key]) is not int or values[key] < 0
                        or values[key] > 512 * 1024 for key in component_keys)
                        or not 0 < values["total"] <= 512 * 1024
                        or sum(values[key] for key in component_keys if key != "total")
                        != values["total"]):
                    complete_components = False
                    break
                counts[side] = values
            if len(counts) != 2:
                continue
            for side in ("validated", "forwarded"):
                for key in component_keys:
                    component_totals[side][key] += counts[side][key]
            measured_component_requests += 1
    complete_usage = all(
        type(item.get("proxy")) is dict
        and type(item["proxy"].get("forwarded")) is int
        and item["proxy"]["forwarded"] >= 0
        and type(item.get("proxy_diagnostics")) is dict
        and type(item["proxy_diagnostics"].get("token_usage")) is list
        and len(item["proxy_diagnostics"]["token_usage"]) == item["proxy"]["forwarded"]
        for item in sessions
    )
    def tokens(key):
        values = [row.get(key) if type(row) is dict else None for row in usage]
        return (sum(values) if complete_usage and values
                and all(type(v) is int and v >= 0 for v in values) else None)
    return {"model_sessions": len(sessions),
            "revalidated_checkpoints": sum(
                item.get("origin") == "cache_revalidated" and item.get("accepted") is True
                for item in attempts),
            "inference_seconds": round(sum(
                value for item in diagnostics for value in item.get("inference_seconds", [])), 3),
            "validation_seconds": round(report.get("validation_seconds", 0), 3),
            "prompt_tokens": tokens("prompt_tokens"),
            "completion_tokens": tokens("completion_tokens"),
            "request_component_bytes": {
                "measured_requests": measured_component_requests,
                "complete": complete_components,
                "validated": component_totals["validated"] if complete_components else None,
                "forwarded": component_totals["forwarded"] if complete_components else None,
            },
            "functional_completion": report.get("accepted") is True}


def bounded_result(status, diagnosis, **extra):
    return dict(status=status, diagnosis=diagnosis, **extra)


def test_repair_diagnosis(code, stderr):
    """Classify a rejected unittest result; never copy arbitrary output into prompts."""
    if code is None or code < 0:
        return None
    patterns = (
        ("TEST_SYNTAX", rb"^(?:SyntaxError|IndentationError|TabError)(?::|$)"),
        ("TEST_IMPORT", rb"^(?:ImportError|ModuleNotFoundError)(?::|$)"),
        ("TEST_DISCOVERY", rb"^Ran 0 tests? in [0-9.]+s$"),
        ("TEST_ASSERTION", rb"^(?:FAIL: |AssertionError(?::|$))"),
        ("TEST_RUNTIME", rb"^(?:ERROR: |(?:Type|Value|Name|Attribute|FileNotFound|Key|Index|Runtime)Error(?::|$))"),
    )
    for diagnosis, pattern in patterns:
        if re.search(pattern, stderr, re.M):
            return diagnosis
    return "TEST_UNCLASSIFIED" if code > 0 else None


def rejected_test_observation(code, stderr):
    """Report bounded observations, never use these counts as acceptance evidence."""
    counts = re.findall(rb"^Ran ([0-9]{1,4}) tests? in [0-9.]+s$", stderr, re.M)
    if code is None or code < 0:
        outcome = "PROCESS_INTERRUPTED"
    elif code == 0:
        outcome = "REPORT_NOT_ACCEPTED"
    elif test_repair_diagnosis(code, stderr) not in (None, "TEST_UNCLASSIFIED"):
        outcome = "CLASSIFIED_FAILURE"
    else:
        outcome = "UNCLASSIFIED_FAILURE"
    return {"outcome": outcome, "reported_cases": int(counts[0]) if len(counts) == 1 else None}


def candidate_tests(updates, task, source, root):
    test = task["test"]
    if not updates or test not in updates:
        return bounded_result("RED", "MISSING_BEHAVIORAL_TEST", cases=0)
    missing = sorted(set(task["editable"]) - updates.keys())
    if missing:
        return bounded_result("RED", "INCOMPLETE_TASK", files=missing, cases=0)
    existing_test = source / test
    if existing_test.is_file():
        existing = broker.read_bounded(existing_test, workspace.MAX_FILE)
        required_prefix = existing if existing.endswith(b"\n") else existing + b"\n"
        if not updates[test].encode("utf-8").startswith(required_prefix):
            return bounded_result("RED", "APPEND_TO_EXISTING_TEST", file=test, cases=0)
    for path, text in updates.items():
        try:
            resolver._validate_merged_bytes(path, text.encode("utf-8"))
        except SyntaxError as error:
            return bounded_result("RED", "PYTHON_SYNTAX", file=path, line=error.lineno, cases=0)
        except (ValueError, UnicodeError, RecursionError):
            return bounded_result("RED", "STATIC_SCOPE_REJECTED", file=path, cases=0)

    with tempfile.TemporaryDirectory(prefix="tests-", dir=root) as temp:
        scratch = Path(temp)
        product = scratch / "product"
        shutil.copytree(source, product, copy_function=shutil.copyfile)
        for path, text in updates.items():
            destination = product / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding="utf-8")
        task_tmp = scratch / "temp"
        task_tmp.mkdir()
        argv = boundary.sandbox_base() + [
            "--ro-bind",
            str(product),
            "/product",
            "--bind",
            str(task_tmp),
            "/scratch",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/scratch",
            "--setenv",
            "TMPDIR",
            "/scratch",
            "--setenv",
            "PYTHONPATH",
            "/product:/product/assets/live",
            "--chdir",
            "/product",
            "/usr/bin/prlimit",
            "--cpu=20",
            "--as=536870912",
            "--nproc=96",
            "--fsize=8388608",
            "--",
            "/usr/bin/python3",
            "-B",
            "-m",
            "unittest",
            "-v",
            test,
        ]
        try:
            code, stdout, stderr = trial.bounded_process(
                argv, task_tmp, {"PATH": "/usr/bin:/bin"}, timeout=MAX_TEST_SECONDS
            )
        except trial.TrialFailure as error:
            return bounded_result("RED", error.category, cases=0)
        matches = re.findall(rb"^Ran ([1-9][0-9]{0,3}) tests? in [0-9.]+s$", stderr, re.M)
        if code == 0 and len(matches) == 1 and stderr.rstrip().endswith(b"\nOK"):
            return bounded_result("PASS", "BEHAVIORAL_TESTS_PASSED", cases=int(matches[0]))
        if b"bwrap:" in stderr:
            return bounded_result("RED", boundary.classify_failure(stderr), cases=0)
        # Send only narrowly formatted unittest diagnostics back to the model.
        # The controller report and uploaded artifacts omit these lines.
        diagnostics = [
            line[:220]
            for line in (stdout + stderr).decode("utf-8", errors="replace").splitlines()
            if re.match(
                r"^(FAIL: |ERROR: |AssertionError\b|"
                r"(?:Import|ModuleNotFound|Type|Value|Name|Attribute|FileNotFound)Error: )",
                line,
            )
        ]
        return bounded_result("RED", "BEHAVIORAL_TESTS_FAILED", details=diagnostics[-6:], cases=0,
                              repair_diagnosis=test_repair_diagnosis(code, stderr),
                              observation=rejected_test_observation(code, stderr))


class TestController:
    def __init__(self, task, source, root):
        self.task, self.source, self.root = task, source, root
        self.observed = []
        self.verdicts = []
        self.passing = None
        self.timings = {}

    def serve(self, channel):
        with channel.makefile("rb") as stream:
            for _ in range(broker.MAX_CALLS + 1):
                raw = stream.readline(MAX_TEST_REQUEST + 1)
                if not raw:
                    return
                if not raw.endswith(b"\n") or len(raw) > MAX_TEST_REQUEST:
                    raise ValueError("TEST_REQUEST_LIMIT")
                updates = json.loads(raw)
                if (
                    type(updates) is not dict
                    or set(updates) - set(self.task["editable"])
                    or any(
                        type(text) is not str
                        or not 0 < len(text.encode("utf-8")) <= workspace.MAX_FILE
                        for text in updates.values()
                    )
                ):
                    raise ValueError("TEST_REQUEST_SCOPE")
                result = measured(self.timings, "validation_seconds", candidate_tests,
                                  updates, self.task, self.source, self.root)
                self.observed.append((workspace.revision(updates), result["status"]))
                self.verdicts.append({"status": result["status"], "cases": result["cases"],
                                      "diagnosis": result["diagnosis"],
                                      "edited_files": len(updates)})
                self.passing = (updates, result["cases"]) if result["status"] == "PASS" else None
                channel.sendall((json.dumps(result, ensure_ascii=False) + "\n").encode("utf-8"))
        raise ValueError("TEST_REQUEST_COUNT")


def verify_journal(state, events, controller, references):
    files = sorted(state.glob("event-*.json"))
    if [p.name for p in files] != [f"event-{i:02}.json" for i in range(len(events) + 1)]:
        raise ValueError("DEV_JOURNAL_ORDER")
    rows = [json.loads(broker.read_bounded(path, 2048)) for path in files]
    proof = rows[0].get("proof", {})
    if (
        rows[0].get("event") != "sandbox"
        or type(proof.get("landlock_abi")) is not int
        or proof["landlock_abi"] < 4
        or any(proof.get(key) is not True for key in iterative.PROOF_KEYS)
        or [row.get("event") for row in rows[1:]] != events
        or not controller.passing
    ):
        raise ValueError("DEV_JOURNAL_BINDING")
    edits, tested = {}, []
    for row in rows[1:]:
        if row["event"] in {"replace_candidate", "replace_candidates", "stage_file"}:
            changes = row["edits"] if row["event"] == "replace_candidates" else [row]
            if not isinstance(changes, list) or not 1 <= len(changes) <= workspace.MAX_BATCH_EDITS:
                raise ValueError("DEV_EDIT_BINDING")
            paths = set()
            for change in changes:
                path = change["path"]
                if path in paths or change["before"] != edits.get(path, workspace.digest(references.get(path, ""))):
                    raise ValueError("DEV_EDIT_BINDING")
                paths.add(path)
                edits[path] = change["sha256"]
        if row["event"] == "run_tests":
            tested.append((row["sha256"], row["status"]))
        if "test" in row:
            # Compact calls contain the actual controller test receipt.
            # It must match the cumulative exact-file revision at this event.
            receipt = row["test"]
            if (row["event"] not in {"inspect_task", "replace_candidates", "stage_file"}
                    or type(receipt) is not dict or set(receipt) != {"sha256", "status"}
                    or receipt["status"] not in {"RED", "PASS"}
                    or receipt["sha256"] != workspace.digest(json.dumps(edits, sort_keys=True))
                    or (row["event"] == "inspect_task" and edits)):
                raise ValueError("DEV_TEST_BINDING")
            tested.append((receipt["sha256"], receipt["status"]))
    updates, cases = controller.passing
    if (
        not edits
        or tested != controller.observed
        or tested[0] != (workspace.revision({}), "RED")
        or tested[-1] != (workspace.revision(updates), "PASS")
        or edits != {path: workspace.digest(text) for path, text in updates.items()}
    ):
        raise ValueError("DEV_TEST_BINDING")
    return {path: source.encode("utf-8") for path, source in updates.items()}, cases


def warm_local_model(timeout):
    """Warm the digest-pinned local model with a synthetic, non-product prompt."""
    request = Request("http://127.0.0.1:11434/api/generate",
                      data=json.dumps({"model": providers.LOCAL_MODEL,
                                       "prompt": "Reply OK.", "stream": False,
                                       "think": False, "keep_alive": "30m",
                                       "options": {"num_ctx": providers.CONTEXT,
                                                   "num_predict": 4}}).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(providers.NoRedirect()).open(request, timeout=timeout) as response:
            raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("LOCAL_WARMUP_FAILED")
        row = json.loads(raw)
        if type(row) is not dict or row.get("done") is not True:
            raise ValueError("LOCAL_WARMUP_FAILED")
        keys = ("load_duration", "prompt_eval_count", "prompt_eval_duration",
                "eval_count", "eval_duration", "total_duration")
        metrics = {key: row.get(key) for key in keys}
        if not all(type(value) is int and 0 <= value <= 10**13 for value in metrics.values()):
            raise ValueError("LOCAL_WARMUP_FAILED")
        snapshot = trial.model_snapshot()
        if not snapshot or snapshot.get("context_length", 0) < providers.CONTEXT:
            raise ValueError("LOCAL_WARMUP_CONTEXT")
        return {"metrics": metrics, "loaded_model": snapshot}
    except (OSError, UnicodeError, TypeError, json.JSONDecodeError):
        raise ValueError("LOCAL_WARMUP_FAILED") from None


CHECKPOINT_SCHEMA = "gaslux-registered-checkpoint-v2"
CHECKPOINT_MODEL_DIGEST = "56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90"


def checkpoint_binding(bundle, stage, route, updates):
    import gaslux_opencode_native_dev as native
    task = bundle["task"]
    import gaslux_functional_contracts as functional
    upstream = task.get("upstream", {}).get("file")
    contract = (native.Q4OS_CHECK + native.Q4OS_HELPER_CHECK if task["id"] == native.Q4OS_TASK
                else functional.program(functional.SPECS[task["id"]]))
    return {"schema": CHECKPOINT_SCHEMA, "base": task["base"], "task": task["id"],
            "stage": stage["stage"], "editable": stage["editable"],
            "provider": route.provider, "model": route.model, "model_digest": CHECKPOINT_MODEL_DIGEST,
            "opencode": trial.VERSION, "context": providers.CONTEXT,
            "upstream": hashlib.sha256(bundle["references"][upstream].encode("utf-8")).hexdigest(),
            "upstream_identity": upstream, "upstream_license": task.get("upstream", {}).get("license"),
            "contract": hashlib.sha256(contract.encode()).hexdigest(),
            "stage_goal": hashlib.sha256(stage["stage_goal"].encode()).hexdigest(),
            "controller": hashlib.sha256(Path(__file__).read_bytes()
                + Path(native.__file__).read_bytes() + Path(functional.__file__).read_bytes()).hexdigest(),
            "prefix": workspace.revision(updates),
            "reference_digest": hashlib.sha256(json.dumps(
                bundle["references"], sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")).hexdigest()}


def checkpoint_file(bundle, stage):
    # Each registered contract has its own intermediate cache namespace.
    # Final tests always require a real admitted model session in this run.
    import gaslux_opencode_native_dev as native
    task_id = bundle["task"]["id"]
    directory = os.getenv("GASLUX_CHECKPOINT_DIR")
    if (not directory or not native.controlled_stages(bundle["task"])
            or stage["stage"] not in (1, 2)):
        return None
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink():
        raise ValueError("NATIVE_STAGE_SCOPE")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    prefix = "" if task_id == native.Q4OS_TASK else task_id + "-"
    return root / (prefix + "stage-%d.json" % stage["stage"])


def load_checkpoint(file, binding):
    if file is None or file.is_symlink() or not file.is_file():
        return None
    try:
        if file.stat().st_size > 4 * workspace.MAX_FILE:
            return None
        row = json.loads(file.read_text(encoding="utf-8"))
        if (type(row) is not dict or set(row) != {"binding", "updates", "sha256"}
                or row["binding"] != binding or type(row["updates"]) is not dict):
            return None
        updates = row["updates"]
        if set(updates) != set(binding["editable"]) or any(
            type(text) is not str or not 0 < len(text.encode("utf-8")) <= workspace.MAX_FILE
            for text in updates.values()
        ) or row["sha256"] != workspace.revision(updates):
            return None
        for path, text in updates.items():
            resolver._validate_merged_bytes(path, text.encode("utf-8"))
        return updates
    except (OSError, ValueError, TypeError, SyntaxError, UnicodeError, RecursionError):
        return None


# One release-specific compatibility migration. Only the exact previous reviewed
# controller on the exact dev snapshot may supply Hop's intermediate proposals.
# All other binding fields, file checks and current independent oracles still apply.
HOP_PREVIOUS_CONTROLLER = "dbe67c14e871ba91a82c1103d339e356f4945f2b81a3bcdc71c91faf31cfc61b"
HOP_PREVIOUS_BASE = "121f30d11185115c869d9adf318c3738960c7f45"


# Explicit reviewed compatibility entries; an agent cannot add entries.
# No wildcard matches, and the final test stage is never migrated.
REVIEWED_CHECKPOINT_MIGRATIONS = {
    ("hop-shrink-integration", HOP_PREVIOUS_BASE, stage): HOP_PREVIOUS_CONTROLLER
    for stage in (1, 2)
}


def reviewed_checkpoint_controller(binding):
    if type(binding) is not dict or type(binding.get("stage")) is not int or binding["stage"] not in (1, 2):
        return None
    if type(binding.get("task")) is not str or type(binding.get("base")) is not str:
        return None
    return REVIEWED_CHECKPOINT_MIGRATIONS.get((binding["task"], binding["base"], binding["stage"]))


def load_reviewed_checkpoint(file, binding):
    previous = reviewed_checkpoint_controller(binding)
    if file is None or previous is None:
        return None
    return load_legacy_or_exact_checkpoint(file, dict(binding, controller=previous))


# Proposed exact predecessor transition. This is a fixed controller digest,
# not a wildcard or a model-controlled compatibility decision. All other
# binding fields must remain identical and the current oracle must run.
PREVIOUS_METADATA_CONTROLLER = "3f2623992b06bea1da555f1268bdff73b4a3e2bee243352cae1258d293749d6a"


def reviewed_metadata_transition(binding):
    import gaslux_functional_contracts as functional
    import gaslux_opencode_native_dev as native

    if (type(binding) is not dict or binding.get("schema") != CHECKPOINT_SCHEMA
            or type(binding.get("stage")) is not int or binding["stage"] not in (1, 2)
            or type(binding.get("task")) is not str
            or not native.controlled_stages({"id": binding["task"]})
            or type(binding.get("base")) is not str
            or not re.fullmatch(r"[0-9a-f]{40}", binding["base"])
            or type(binding.get("controller")) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", binding["controller"])
            or binding["controller"] == PREVIOUS_METADATA_CONTROLLER):
        return None
    # Keep the transition limited to existing registered metadata contracts.
    if binding["task"] != native.Q4OS_TASK and binding["task"] not in functional.SPECS:
        return None
    return PREVIOUS_METADATA_CONTROLLER


def load_metadata_transition(file, binding):
    previous = reviewed_metadata_transition(binding)
    if file is None or previous is None:
        return None
    return load_legacy_or_exact_checkpoint(file, dict(binding, controller=previous))


def load_legacy_or_exact_checkpoint(file, binding):
    """Only explicit reviewed legacy transitions may lack the context digest."""
    exact = load_checkpoint(file, binding)
    if exact is not None:
        return exact
    legacy = {key: value for key, value in binding.items() if key != "reference_digest"}
    return load_checkpoint(file, legacy)


def load_compatible_checkpoint_proposal(file, binding):
    """Recover untrusted intermediate bytes, not a prior acceptance decision.

    Base/controller may differ. The exact current source references, task,
    stage goal, contract, model, upstream and accepted prefix must match.
    Legacy rows without source-context evidence are excluded here. Callers
    must run current static and independent behavioral checks again.
    """
    import gaslux_opencode_native_dev as native

    if (file is None or file.is_symlink() or not file.is_file()
            or type(binding) is not dict or binding.get("schema") != CHECKPOINT_SCHEMA
            or type(binding.get("stage")) is not int or binding["stage"] not in (1, 2)
            or not native.controlled_stages({"id": binding.get("task")})
            or not re.fullmatch(r"[0-9a-f]{64}", str(binding.get("reference_digest", "")))):
        return None
    try:
        if file.stat().st_size > 4 * workspace.MAX_FILE:
            return None
        row = json.loads(file.read_text(encoding="utf-8"))
        if type(row) is not dict or type(row.get("binding")) is not dict:
            return None
        previous = row["binding"]
        if (type(previous.get("base")) is not str
                or not re.fullmatch(r"[0-9a-f]{40}", previous["base"])
                or type(previous.get("controller")) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", previous["controller"])):
            return None
        expected = dict(binding, base=previous["base"], controller=previous["controller"])
        if previous != expected:
            return None
        updates = load_checkpoint(file, expected)
        if updates is None:
            return None
        return updates, previous
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def save_cache_row(file, row):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=file.parent,
                                     prefix=".checkpoint-", delete=False) as handle:
        temp = Path(handle.name)
        try:
            json.dump(row, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, file)
    finally:
        temp.unlink(missing_ok=True)


def save_checkpoint(file, binding, edits):
    if file is not None:
        save_cache_row(file, {"binding": binding, "updates": edits, "sha256": workspace.revision(edits)})


def feedback_file(bundle, stage):
    import gaslux_opencode_native_dev as native

    directory = os.getenv("GASLUX_CHECKPOINT_DIR")
    task = bundle["task"]
    if not directory or not native.controlled_stages(task):
        return None
    root = Path(directory)
    parent = root / "feedback"
    task_dir = parent / task["id"]
    if not root.is_absolute() or any(p.is_symlink() for p in (root, parent, task_dir)):
        raise ValueError("NATIVE_STAGE_SCOPE")
    task_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return task_dir / ("stage-%d.json" % stage["stage"])


def feedback_codes(task, stage):
    import gaslux_opencode_native_dev as native
    import gaslux_functional_contracts as functional

    if stage.get("controller_test"):
        return frozenset({"BEHAVIORAL_TESTS_FAILED", *native.TEST_FEEDBACK})
    return frozenset({"STAGE_SYNTAX", *(native.Q4OS_DIAGNOSES if task["id"] == native.Q4OS_TASK
                                          else functional.FEEDBACK)})


def feedback_binding(binding):
    return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


MAX_FEEDBACK_HISTORY = 6


def load_feedback_history(file, binding, allowed):
    """Bounded diagnostic-only history; never retain rejected source or output."""
    if file is None or binding is None or file.is_symlink() or not file.is_file():
        return ()
    try:
        if file.stat().st_size > 1024:
            return ()
        row = json.loads(file.read_text(encoding="utf-8"))
        if type(row) is not dict or row.get("binding") != feedback_binding(binding):
            return ()
        if set(row) == {"schema", "binding", "diagnosis"} and type(row["schema"]) is int and row["schema"] == 1:
            history = [row["diagnosis"]]
        elif set(row) == {"schema", "binding", "history"} and type(row["schema"]) is int and row["schema"] == 2:
            history = row["history"]
        else:
            return ()
        if (type(history) is list and 1 <= len(history) <= MAX_FEEDBACK_HISTORY
                and all(type(item) is str and item in allowed for item in history)):
            return tuple(history)
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return ()


def load_feedback(file, binding, allowed):
    history = load_feedback_history(file, binding, allowed)
    return history[-1] if history else None


def append_feedback(history, diagnosis, allowed):
    if type(diagnosis) is str and diagnosis in allowed:
        return (*history, diagnosis)[-MAX_FEEDBACK_HISTORY:]
    return history


def save_feedback(file, binding, diagnosis, allowed):
    if file is not None and type(diagnosis) is str and diagnosis in allowed:
        history = append_feedback(load_feedback_history(file, binding, allowed), diagnosis, allowed)
        save_cache_row(file, {"schema": 2, "binding": feedback_binding(binding), "history": list(history)})


def registered_checkpoint(row, stage, proposal, source, root):
    """Independently verify the helper and actual consumer before test generation."""
    import gaslux_functional_contracts as functional

    original = (source / row["consumer"]).read_bytes()
    try:
        diagnosis = functional.adapter_diagnosis(row, proposal[row["adapter"]])
        if diagnosis != "PASS":
            return diagnosis
        if stage == 1:
            # Wire a trusted temporary consumer ONLY for the helper oracle.
            # No controller-written consumer is ever returned or published.
            consumer = ast.unparse(functional.expected_consumer(row, original))
        elif stage == 2:
            consumer = proposal[row["consumer"]]
            scoped = {**proposal, row["test"]: ""}
            if not functional.scope(row, scoped, original):
                return "CONSUMER_SCOPE"
        else:
            raise ValueError("NATIVE_STAGE_SCOPE")
    except SyntaxError:
        return "AST_SYNTAX"
    except (ValueError, TypeError, RecursionError):
        return "CONSUMER_BASELINE" if stage == 1 else "CONSUMER_SCOPE"
    with tempfile.TemporaryDirectory(prefix="functional-checkpoint-", dir=root) as temp:
        product = Path(temp) / "product"
        shutil.copytree(source, product, copy_function=shutil.copyfile)
        for path, content in ((row["adapter"], proposal[row["adapter"]]), (row["consumer"], consumer)):
            (product / path).write_text(content, encoding="utf-8")
        return functional.check_diagnosis(row, product, root)


def staged_native(binary, ripgrep, route, bundle, source, root, timeout, result):
    """Validate cached and generated deltas on exact dev; never reuse agent scratch."""
    import gaslux_opencode_native_dev as native

    import gaslux_functional_contracts as functional

    row = functional.SPECS.get(bundle["task"]["id"])
    investigation = bundle.get("investigation")
    if investigation is not None:
        if (row is None or type(investigation) is not dict
                or set(investigation) != {"seeds", "diagnosis"}
                or type(investigation["seeds"]) is not dict
                or set(investigation["seeds"]) != {row["adapter"], row["consumer"]}
                or any(type(text) is not str for text in investigation["seeds"].values())
                or investigation["diagnosis"] not in native.TEST_FEEDBACK):
            raise ValueError("NATIVE_STAGE_SCOPE")
    stages = native.local_stages(bundle["task"], bundle.get("references"))
    deadline = time.monotonic() + timeout
    product = root / "checkpoint-product"
    shutil.copytree(source, product, copy_function=shutil.copyfile)
    updates = {}
    warmup = result.get("warmup", {}).get("metrics", {})
    measurements = [{"completion_tokens": warmup.get("eval_count"),
                     "predicted_ms": warmup.get("eval_duration", 0) / 10**6}]
    result["stages"] = []
    for stage in stages:
        report = {"stage": stage["stage"], "editable": stage["editable"], "accepted": False,
                  "attempts": []}
        result["stages"].append(report)
        result["failure_stage"] = "native_stage_" + str(stage["stage"])
        # Investigation seeds are untrusted bytes from the exact failed PR.
        # Keep them separate from normal generation caches and feedback.
        file = None if investigation is not None else checkpoint_file(bundle, stage)
        diagnostic = None if investigation is not None else feedback_file(bundle, stage)
        binding = checkpoint_binding(bundle, stage, route, updates) if file or diagnostic else None
        allowed_feedback = (feedback_codes(bundle["task"], stage)
                            if native.controlled_stages(bundle["task"]) else frozenset())
        seeded = investigation is not None and not stage.get("controller_test")
        cached = ({path: investigation["seeds"][path] for path in stage["editable"]}
                  if seeded else load_checkpoint(file, binding))
        previous_controller = None
        previous_base = None
        if cached is None:
            cached = load_reviewed_checkpoint(file, binding)
            if cached is not None:
                previous_controller = reviewed_checkpoint_controller(binding)
        if cached is None:
            cached = load_metadata_transition(file, binding)
            if cached is not None:
                previous_controller = reviewed_metadata_transition(binding)
        if cached is None:
            compatible = load_compatible_checkpoint_proposal(file, binding)
            if compatible is not None:
                cached, previous = compatible
                previous_controller = previous["controller"]
                previous_base = previous["base"]
        migrated = previous_controller is not None
        if file and (file.exists() or file.is_symlink()) and cached is None:
            file.unlink()
        history = load_feedback_history(diagnostic, binding, allowed_feedback)
        if investigation is not None and stage.get("controller_test"):
            history = append_feedback(history, investigation["diagnosis"], allowed_feedback)
        correction = history[-1] if history else None
        if correction:
            report["restored_diagnosis"] = correction
            report["restored_diagnostic_history"] = list(history)
        native_attempts = 0
        for _ in range(3 if cached is not None else 2):
            remaining = int(deadline - time.monotonic())
            if remaining < 35:
                raise ValueError("NATIVE_STAGE_BUDGET")
            budget = local_session_budget(stage, remaining, measurements)
            stage_route = replace(route, timeout=min(route.timeout, budget["call_seconds"]))
            attempt_report = {"origin": ("investigation_seed" if seeded else "cache_revalidated")
                              if cached is not None else "native", "accepted": False}
            report["attempts"].append(attempt_report)
            # All retries start from the last accepted prefix, not rejected bytes.
            migrated_attempt = cached is not None and migrated
            if cached is not None:
                edits = cached
                cached = None
                if migrated_attempt:
                    attempt_report["previous_controller"] = previous_controller
                    if previous_base is not None:
                        attempt_report["previous_base"] = previous_base
                        attempt_report["compatibility"] = "untrusted_proposal_revalidated"
            else:
                # The earlier second rejection already changed the prompt to
                # reconstruction. A third identical failure on this exact
                # binding blocks further model spend until context changes.
                if len(history) >= 3 and len(set(history[-3:])) == 1:
                    attempt_report.update(origin="blocked", diagnosis=history[-1],
                                          strategy="blocked_repeated_failure")
                    raise ValueError("NATIVE_REPEATED_FAILURE")
                native_attempts += 1
                repair_task = dict(stage, correction=correction, correction_history=history)
                attempt_report["repair_strategy"] = native.repair_strategy(repair_task)
                attempt_report["budget"] = budget
                with tempfile.TemporaryDirectory(prefix="native-stage-", dir=root) as temp:
                    edits = native.run_native(binary, ripgrep, stage_route,
                                              dict(bundle, task=repair_task),
                                              product, Path(temp), attempt_report,
                                              budget["session_seconds"])
                measurements.extend(
                    attempt_report.get("proxy_diagnostics", {}).get("token_usage", []))
            if set(edits) != set(stage["editable"]) or set(edits) & updates.keys():
                raise ValueError("NATIVE_STAGE_SCOPE")
            try:
                for path, text in edits.items():
                    resolver._validate_merged_bytes(path, text.encode("utf-8"))
            except SyntaxError:
                # A malformed proposal never reaches a behavioral check. Only
                # this bounded, non-authority error receives a repair attempt.
                diagnosis = "TEST_SYNTAX" if stage.get("controller_test") else "STAGE_SYNTAX"
                if diagnosis not in allowed_feedback:
                    raise
                attempt_report["diagnosis"] = diagnosis
                report.update({key: value for key, value in attempt_report.items() if key != "accepted"})
                if attempt_report["origin"] == "investigation_seed":
                    raise ValueError("NATIVE_STAGE_CONTRACT") from None
                if attempt_report["origin"] == "cache_revalidated":
                    file.unlink(missing_ok=True)
                    continue
                save_feedback(diagnostic, binding, diagnosis, allowed_feedback)
                history = append_feedback(history, diagnosis, allowed_feedback)
                if native_attempts == 1:
                    correction = diagnosis
                    continue
                raise ValueError("NATIVE_STAGE_CONTRACT") from None
            proposal = {**updates, **edits}
            verdict = "PASS"
            failure = "NATIVE_STAGE_CONTRACT"
            if bundle["task"]["id"] == native.Q4OS_TASK and not stage["stage_test"]:
                with tempfile.TemporaryDirectory(prefix="checkpoint-verify-", dir=root) as temp:
                    check_product = Path(temp) / "product"
                    shutil.copytree(product, check_product, copy_function=shutil.copyfile)
                    for path, text in edits.items():
                        destination = check_product / path
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        destination.write_text(text, encoding="utf-8")
                    verdict = measured(result, "validation_seconds", native.q4os_check,
                                       check_product, root, helper_only=stage["stage"] == 1)
                attempt_report["checkpoint_contract"] = verdict
            elif row and not stage["stage_test"]:
                verdict = measured(result, "validation_seconds", registered_checkpoint,
                                   row, stage["stage"], proposal, source, root)
                attempt_report["checkpoint_contract"] = verdict
            if stage.get("controller_test"):
                check = measured(result, "validation_seconds", candidate_tests,
                                 proposal, bundle["task"], source, root)
                attempt_report["checkpoint_tests"] = {key: check[key] for key in ("status", "diagnosis", "cases")}
                if "observation" in check:
                    attempt_report["checkpoint_tests"]["observation"] = check["observation"]
                if check["status"] != "PASS" or check["cases"] < 5:
                    verdict = check["diagnosis"] if check["status"] != "PASS" else "INSUFFICIENT_CASES"
                    if verdict == "BEHAVIORAL_TESTS_FAILED":
                        repair = check.get("repair_diagnosis")
                        if type(repair) is str and repair in native.TEST_FEEDBACK:
                            verdict = repair
                            attempt_report["checkpoint_tests"]["repair_diagnosis"] = repair
                    failure = "NATIVE_TEST_REJECTED"
            report.update({key: value for key, value in attempt_report.items() if key != "accepted"})
            if verdict != "PASS":
                attempt_report["diagnosis"] = verdict
                if attempt_report["origin"] == "investigation_seed":
                    raise ValueError("NATIVE_STAGE_CONTRACT")
                if attempt_report["origin"] == "cache_revalidated":
                    file.unlink(missing_ok=True)
                    continue
                feedback = "BEHAVIORAL_TESTS_FAILED" if verdict == "INSUFFICIENT_CASES" else verdict
                save_feedback(diagnostic, binding, feedback, allowed_feedback)
                history = append_feedback(history, feedback, allowed_feedback)
                if (verdict in native.Q4OS_DIAGNOSES or verdict in
                        ("BEHAVIORAL_TESTS_FAILED", "INSUFFICIENT_CASES") or
                        (stage.get("controller_test") and verdict in native.TEST_FEEDBACK) or
                        (row and verdict in functional.FEEDBACK)) and native_attempts == 1:
                    correction = feedback
                    continue
                raise ValueError(failure)
            for path, text in edits.items():
                destination = product / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(text, encoding="utf-8")
            updates = proposal
            attempt_report.update(accepted=True, checkpoint_sha256=workspace.revision(updates))
            report.update(accepted=True, checkpoint_sha256=workspace.revision(updates))
            if attempt_report["origin"] == "native" or migrated_attempt:
                # A migrated row is rebound only after the current static and
                # independent checks passed above, never on a cache hit alone.
                save_checkpoint(file, binding, edits)
            if diagnostic is not None:
                diagnostic.unlink(missing_ok=True)
            break
        if not report["accepted"]:
            raise ValueError("NATIVE_STAGE_CONTRACT")
    return updates


def normalized_python_ast(text):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            docstring = ast.get_docstring(node)
            if docstring is not None:
                node.body[0].value.value = docstring
    return ast.dump(tree)


def format_native_python(updates):
    """Match repository formatting before testing the candidate that will be published."""
    config = Path(__file__).resolve().parents[1] / "pyproject.toml"
    normalized = dict(updates)
    for path, text in updates.items():
        if not path.endswith(".py"):
            continue
        command = [sys.executable, "-I", "-m", "ruff", "format", "--config", str(config),
                   "--stdin-filename", path, "-"]
        result = subprocess.run(command, input=text.encode("utf-8"), capture_output=True, timeout=15)
        if result.returncode:
            raise ValueError("NATIVE_FORMAT_REJECTED")
        formatted = result.stdout.decode("utf-8")
        if normalized_python_ast(text) != normalized_python_ast(formatted):
            raise ValueError("NATIVE_FORMAT_REJECTED")
        normalized[path] = formatted
    return normalized


def validate_final_candidate(updates, task, source, root, result, *, expected_cases=None):
    """Apply the same immutable-byte acceptance contracts to every provider."""
    import gaslux_opencode_native_dev as native
    import gaslux_functional_contracts as functional

    result["failure_stage"] = "format"
    if set(updates) != set(task["editable"]):
        raise ValueError("NATIVE_STAGE_SCOPE")
    updates = format_native_python(updates)
    result["failure_stage"] = "independent_tests"
    check = candidate_tests(updates, task, source, root)
    result["independent_tests"] = {key: check[key] for key in ("status", "diagnosis", "cases")}
    if "observation" in check:
        result["independent_tests"]["observation"] = check["observation"]
    row = functional.SPECS.get(task["id"])
    q4os = task["id"] == native.Q4OS_TASK
    if (check["status"] != "PASS" or
            (expected_cases is not None and check["cases"] != expected_cases) or
            ((row or q4os) and check["cases"] < 5)):
        raise ValueError("NATIVE_TEST_REJECTED")
    if row or q4os:
        result["failure_stage"] = "independent_contract"
        if row and not functional.scope(row, updates, (source / row["consumer"]).read_bytes()):
            result["independent_contract"] = "CONSUMER_SCOPE"
            raise ValueError("NATIVE_CONTRACT_REJECTED")
        with tempfile.TemporaryDirectory(prefix="final-contract-", dir=root) as temp:
            product = Path(temp) / "product"
            shutil.copytree(source, product, copy_function=shutil.copyfile)
            for path, text in updates.items():
                destination = product / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(text, encoding="utf-8")
            result["independent_contract"] = (native.q4os_check(product, root) if q4os
                                              else functional.check_diagnosis(row, product, root))
        if result["independent_contract"] != "PASS":
            raise ValueError("NATIVE_CONTRACT_REJECTED")
    return updates, check["cases"]


def native_attempt(binary, ripgrep, route, task, source, root, timeout, result, started):
    import gaslux_opencode_native_dev as native

    candidate = None
    try:
        # Reject unavailable isolation before loading a multi-gigabyte model.
        result["failure_stage"] = "isolation_preflight"
        boundary.namespace_preflight()
        broker.landlock_abi()
        if task["task"]["id"] == native.Q4OS_TASK:
            result["independent_baseline"] = native.q4os_check(source, root)
            if result["independent_baseline"] != "MISSING_CONTRACT":
                raise ValueError("NATIVE_BASELINE_SCOPE")
        result["failure_stage"] = "local_warmup"
        remaining = int(timeout - (time.monotonic() - started))
        if remaining < 35:
            raise ValueError("NATIVE_STAGE_BUDGET")
        result["warmup"] = warm_local_model(min(MAX_LOCAL_WARMUP, remaining))
        remaining = int(timeout - (time.monotonic() - started))
        if remaining < 35:
            raise ValueError("NATIVE_STAGE_BUDGET")
        updates = staged_native(binary, ripgrep, route, task, source, root, remaining, result)
        updates, cases = measured(result, "validation_seconds", validate_final_candidate,
                                  updates, task["task"], source, root, result)
        snapshot = trial.model_snapshot()
        result["ollama_loaded_model"] = snapshot
        if not snapshot or snapshot.get("context_length", 0) < providers.CONTEXT:
            raise ValueError("MODEL_CONTEXT_NOT_APPLIED")
        result.update(accepted=True, cases=cases, tested_sha256=workspace.revision(updates),
                      profile="native-staged-v1", failure_stage=None)
        candidate = {path: text.encode("utf-8") for path, text in updates.items()}
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        fixed = {"NATIVE_TREE_SCOPE", "NATIVE_TREE_SPECIAL", "NATIVE_TREE_LIMIT", "NATIVE_DELETION",
                 "NATIVE_DIFF_SCOPE", "NATIVE_MODE_SCOPE", "NATIVE_DIFF_BYTES", "NATIVE_TOOL_SCOPE",
                 "NATIVE_COMMAND_SCOPE", "NATIVE_EVENT_SCOPE", "NATIVE_SKILL_WITNESS",
                 "NATIVE_OPERATION_WITNESS", "NATIVE_ROUTE_SCOPE", "NATIVE_PROXY_CLEANUP",
                 "NATIVE_BOUNDARY_REJECTED", "NATIVE_BASELINE_SCOPE", "NATIVE_TEST_REJECTED",
                 "NATIVE_CONTRACT_REJECTED", "NATIVE_CLI_ERROR", "NATIVE_TEST_SCOPE",
                 "NATIVE_STAGE_SCOPE", "NATIVE_STAGE_BUDGET", "NATIVE_STAGE_CONTRACT", "NATIVE_FORMAT_REJECTED",
                 "LOCAL_WARMUP_FAILED", "LOCAL_WARMUP_CONTEXT", "NATIVE_OUTPUT_LIMIT",
                 "NATIVE_REPEATED_FAILURE"}
        result["failure"] = str(error) if type(error) is ValueError and str(error) in fixed else iterative.fixed_failure(error)
        if isinstance(error, (trial.TrialFailure, boundary.BoundaryFailure)):
            result["failure_detail"] = getattr(error, "detail", None) or str(error)
    result["elapsed_seconds"] = round(time.monotonic() - started, 2)
    result["metrics"] = execution_metrics(result)
    return candidate, result


def attempt(binary, ripgrep, route, task, source, root, timeout):
    import gaslux_functional_contracts as functional

    started = time.monotonic()
    result = {
        "provider": route.provider,
        "model": route.model,
        "catalog_context": route.context,
        "requested_context": providers.CONTEXT,
        "opencode_version": trial.VERSION,
        "accepted": False,
    }
    local = route.provider == "ollama"
    if local:
        return native_attempt(binary, ripgrep, route, task, source, root, timeout, result, started)
    controller = TestController(task["task"], source, root)
    try:
        state, events, skills = runtime.run(
            binary,
            root,
            None,
            providers.CONTEXT,
            REGISTERED_CLOUD_PROMPT if task["task"]["id"] in functional.SPECS else PROMPT,
            result,
            development=task,
            test_ipc=controller.serve,
            route=route,
            ripgrep=ripgrep,
            timeout=timeout,
        )
        updates, cases = verify_journal(state, events, controller, task["references"])
        # Revalidate and format only extracted bytes, never the mutable agent scratch.
        normalized, cases = measured(result, "validation_seconds", validate_final_candidate,
            {path: raw.decode("utf-8") for path, raw in updates.items()},
            task["task"], source, root, result, expected_cases=cases,
        )
        updates = {path: text.encode("utf-8") for path, text in normalized.items()}
        result.update(
            accepted=True,
            native_skills=skills,
            native_operations=events,
            cases=cases,
            tested_sha256=workspace.revision(normalized),
            failure_stage=None,
        )
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        updates = None
        result["failure"] = iterative.fixed_failure(error)
        if isinstance(error, (trial.TrialFailure, boundary.BoundaryFailure)):
            result["failure_detail"] = getattr(error, "detail", None) or str(error)
    result["test_verdicts"] = controller.verdicts
    result["validation_seconds"] = round(result.get("validation_seconds", 0)
                                          + controller.timings.get("validation_seconds", 0), 3)
    result["elapsed_seconds"] = round(time.monotonic() - started, 2)
    result["metrics"] = execution_metrics(result)
    return updates, result


def generate(
    binary, ripgrep, repo, base, gap, upstream, router, *, mode, start_time, compare=False,
    investigation=None
):
    deadline = start_time + (MAX_CLOUD_SECONDS if mode == "cloud" else MAX_LOCAL_SECONDS)
    observations = []
    accepted = None
    with tempfile.TemporaryDirectory(prefix="gaslux-dev-opencode-") as temp:
        root = Path(temp)
        source = root / "product"
        shadow.read_tree(repo, base, source)
        task = prepare_task(gap, base, source, upstream)
        if investigation is not None:
            if mode != "local" or compare:
                raise ValueError("NATIVE_ROUTE_SCOPE")
            task["investigation"] = investigation
        for route in router.available():
            remaining = int(deadline - time.monotonic())
            if remaining < 35 or len(observations) >= MAX_CLOUD_ATTEMPTS:
                break
            with tempfile.TemporaryDirectory(prefix="session-", dir=root) as session:
                cap = MAX_CLOUD_SESSION if mode == "cloud" else MAX_LOCAL_SECONDS
                updates, report = attempt(
                    binary, ripgrep, route, task, source, Path(session), min(cap, remaining)
                )
            report["mission_sha256"] = workspace.digest(
                json.dumps(task["task"]["contract"], sort_keys=True))
            observations.append(report)
            router.observe(route, report)
            if report.get("retry_after_seconds"):
                router.pause(route, report["retry_after_seconds"])
            elif (
                (report.get("proxy_diagnostics") or {})
                .get("denial_categories", {})
                .get("UPSTREAM_AUTH")
            ):
                router.pause(route, 900)
            elif mode == "cloud" and not report.get("accepted"):
                errors = (report.get("proxy_diagnostics") or {}).get("upstream_http_errors", [])
                denials = (report.get("proxy_diagnostics") or {}).get("denial_categories", {})
                if (any(row.get("status") in (400, 404, 405, 415, 422) for row in errors)
                        or denials.get("SSE_AFTER_FINISH")):
                    router.reject_route(route)
            if updates is not None:
                accepted = accepted or (updates, report)
                if not compare:
                    break
            if report.get("failure_detail") in {
                "BWRAP_NAMESPACE_DENIED",
                "BWRAP_UNAVAILABLE",
                "BWRAP_OPTION_UNSUPPORTED",
                "SKILL_RIPGREP_MISSING",
                "LANDLOCK_UNAVAILABLE",
            }:
                break
    return accepted, observations
