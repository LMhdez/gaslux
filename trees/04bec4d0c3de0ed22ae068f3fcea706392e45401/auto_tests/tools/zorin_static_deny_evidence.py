"""Untrusted, in-memory static clues derived from Zorin PR #347.

No source authentication, filesystem access, subprocesses or writer authority.
"""

import ast
import re


class StaticEvidenceDenied(ValueError):
    """Malformed or excessive evidence cannot be interpreted."""


MAX_SOURCE_BYTES = 512 * 1024
MAX_CALLS = 4096
MAX_REFERENCES = 300
MAX_EXPRESSION = 120
WATCH = re.compile(
    r"(?i)(?:partman|parted|select_disk|write_line|read_line|"
    r"write_part_entry|remove_part_entry|mkdir_part_entry|"
    r"commit|filesystem|format|mount|resize|grub|efiboot|nvram|"
    r"preseed|subprocess|popen|os\.system|\.write|\.flush|"
    r"execute|run_command|wipefs|sfdisk|mkfs|bootdev)"
)
SHELL_EFFECTS = re.compile(
    r"(?i)(?<![a-z0-9_-])(?:parted|partman|sfdisk|wipefs|mkfs(?:\.[a-z0-9_-]+)?|"
    r"resize2fs|ntfsresize|mount|umount|grub-install|efibootmgr|"
    r"dd|mkswap|fsck(?:\.[a-z0-9_-]+)?|pvcreate|lvcreate|"
    r"blockdev|debconf|eval|commit|format)(?![a-z0-9_-])"
)


def _text(source):
    if type(source) is not bytes or not 0 < len(source) <= MAX_SOURCE_BYTES:
        raise StaticEvidenceDenied("source bounds")
    try:
        return source.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise StaticEvidenceDenied("source encoding") from exc


def _expression(node):
    value = ast.unparse(node)
    return value[:MAX_EXPRESSION]


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _call_name(node.value) + "." + node.attr
    return "<dynamic>"


def python_call_clues(source):
    """Describe partial AST clues; only if/else guards are tracked."""
    text = _text(source)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise StaticEvidenceDenied("unparseable source") from exc
    try:
        calls = []
        scopes = []
        guards = []

        class Scan(ast.NodeVisitor):
            def _scope(self, node):
                scopes.append(node.name)
                self.generic_visit(node)
                scopes.pop()

            visit_ClassDef = _scope
            visit_FunctionDef = _scope
            visit_AsyncFunctionDef = _scope

            def visit_If(self, node):
                self.visit(node.test)
                expression = _expression(node.test)
                for branch, statements in (("if", node.body), ("else", node.orelse)):
                    guards.append({"branch": branch, "expression": expression})
                    for statement in statements:
                        self.visit(statement)
                    guards.pop()

            def visit_Call(self, node):
                name = _call_name(node.func)
                if WATCH.search(name):
                    if len(calls) >= MAX_CALLS:
                        raise StaticEvidenceDenied("call coverage truncated")
                    calls.append(
                        {
                            "caller": ".".join(scopes) or "<module>",
                            "callee": name,
                            "line": node.lineno,
                            "arguments": [_expression(arg) for arg in node.args[:4]],
                            "argumentsMayBeIncomplete": True,
                            "ifBranches": guards[:6],
                            "guardsTruncated": len(guards) > 6,
                            "status": "STATIC_CALLSITE_NOT_EXECUTION",
                        }
                    )
                self.generic_visit(node)

        Scan().visit(tree)
    except (SyntaxError, RecursionError, MemoryError) as exc:
        raise StaticEvidenceDenied("unparseable source") from exc
    return {
        "calls": calls,
        "coverage": "PARTIAL_LEXICAL_CLUES_ONLY",
        "emptyCluesProveAbsence": False,
        "dynamicCallsMayBeOmitted": True,
        "ifBranchesCoverage": "IF_ELSE_ONLY_OTHER_CONTROL_FLOW_UNTRACKED",
        "completeCallGraphVerified": False,
        "sourceAuthenticated": False,
        "runtimeReachabilityProven": False,
        "firstPersistentWriteVerified": False,
        "authorization": "DENY_NO_WRITER",
    }


def shell_token_clues(source):
    """Report non-exhaustive lexical clues; missing tokens prove nothing."""
    references = []
    sources = []
    for line_number, line in enumerate(_text(source).splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^(?:\.|source)\s+([^\s;|&]+)", line)
        if match:
            if len(sources) >= MAX_REFERENCES:
                raise StaticEvidenceDenied("source references truncated")
            sources.append({"line": line_number, "expression": match.group(1)[:MAX_EXPRESSION]})
        for token in SHELL_EFFECTS.finditer(line):
            if len(references) >= MAX_REFERENCES:
                raise StaticEvidenceDenied("shell coverage truncated")
            references.append({"line": line_number, "token": token.group(0)})
    return {
        "sourceReferences": sources,
        "effectCandidates": references,
        "coverage": "PARTIAL_LEXICAL_CLUES_ONLY",
        "emptyCluesProveAbsence": False,
        "dynamicCallsMayBeOmitted": True,
        "tokenListExhaustive": False,
        "completeShellDependenciesAuthenticated": False,
        "sourceAuthenticated": False,
        "runtimeEffectsAuthenticated": False,
        "firstPersistentWriteVerified": False,
        "authorization": "DENY_NO_WRITER",
    }
