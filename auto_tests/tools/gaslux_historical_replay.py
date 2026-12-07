"""Offline conservative historical replay: no checkout, candidate execution or API.
Inputs are inventory evidence, never authorization. Conflicting files are deferred.
"""
import base64
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

SHA = re.compile(r"[0-9a-f]{40}")
MAX_PATCH = 2 * 1024 * 1024
MAX_FILES = 256
REGULAR_MODES = {b"000000", b"100644", b"100755"}


def supported_changes(raw):
    """Only regular-file changes with unambiguous relative paths.
    Rename detection is disabled: a rename is an explicit deletion/addition.
    This is not a substitute for role-specific publication policy.
    """
    rows = raw.split(b"\0")
    if not raw or rows.pop() != b"" or len(rows) % 2 or len(rows) > MAX_FILES * 2:
        return False
    seen = set()
    for header, path in zip(rows[::2], rows[1::2]):
        fields = header.split()
        if (len(fields) != 5 or fields[0][:1] != b":"
                or fields[0][1:] not in REGULAR_MODES
                or fields[1] not in REGULAR_MODES or fields[4] not in (b"A", b"D", b"M")
                or not re.fullmatch(rb"[A-Za-z0-9_. /-]{1,512}", path)
                or path in seen
                or any(part in (b"", b".", b"..") or part.lower() in
                       (b".git", b".gitmodules", b".gitattributes") or part.endswith(b" ")
                       for part in path.split(b"/"))):
            return False
        seen.add(path)
    return True


def replay(repository, hint):
    result = {"status": "REPLAY_DENIED", "merge_authorized": False,
              "close_authorized": False, "fresh_ci_and_safety_required": True}
    keys = ("source_base", "source_head", "target_head", "source_base_tree",
            "source_head_tree", "target_tree")
    if (type(hint) is not dict or hint.get("status") != "ISOLATED_REPLAY_REQUIRED"
            or hint.get("merge_authorized") is not False
            or hint.get("close_authorized") is not False
            or hint.get("fresh_ci_and_safety_required") is not True
            or type(hint.get("pr")) is not int or hint["pr"] <= 0
            or hint.get("target") not in ("main", "dev")
            or any(type(hint.get(k)) is not str or not SHA.fullmatch(hint[k]) for k in keys)):
        return result
    # Caller supplies a trusted complete local checkout; do not fetch network objects.
    # No inherited tokens, Git config injection, SSH agent or credential helper.
    with tempfile.TemporaryDirectory(prefix="gaslux-history-replay-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir()
        env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_CONFIG_HOME": str(home),
               "LANG": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1",
               "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
               "GIT_ALLOW_PROTOCOL": ""}
        source = Path(repository).resolve(strict=True)
        isolated = root / "repo"
        def git(where, *args, output_limit=MAX_PATCH):
            # Linux runner, hard per-process CPU/address-space/file/FD bounds.
            # A disposable resource-limited OS sandbox is still required by
            # any future operational caller for aggregate disk/memory limits.
            with tempfile.TemporaryFile(dir=root) as out:
                subprocess.run(["/usr/bin/prlimit", "--as=536870912",
                                "--cpu=15", "--nofile=64",
                                f"--fsize={output_limit + 1}", "--",
                                "/usr/bin/git", "-C", str(where),
                                "-c", "core.hooksPath=/dev/null", *args],
                               env=env, stdin=subprocess.DEVNULL, stdout=out,
                               stderr=subprocess.DEVNULL, check=True, timeout=30)
                if out.tell() > output_limit:
                    raise ValueError("Git output exceeds bound")
                out.seek(0)
                return out.read(output_limit + 1)
        def sha(where, *args):
            value = git(where, *args).decode("ascii").strip()
            if not SHA.fullmatch(value):
                raise ValueError("Invalid git object ID")
            return value
        try:
            objects = Path(git(source, "rev-parse", "--path-format=absolute",
                               "--git-path", "objects").decode().strip()).resolve(strict=True)
            # An alternate is read-only to Git; all new objects/index stay disposable.
            if not objects.is_dir() or any(c in str(objects) for c in ("\n", "\r", ":")):
                return result
            git(root, "init", "--quiet", "--template=", str(isolated))
            env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(objects)
            for commit_key, tree_key in zip(keys[:3], keys[3:]):
                if sha(isolated, "rev-parse", hint[commit_key] + "^{commit}") != hint[commit_key]:
                    return result
                if sha(isolated, "rev-parse", hint[commit_key] + "^{tree}") != hint[tree_key]:
                    return result
            # Exact source range must be ancestral; never silently replay a different diff.
            git(isolated, "merge-base", "--is-ancestor", hint["source_base"], hint["source_head"])
            # Resolve only trivial tree-level identities (unilateral deletion
            # of an otherwise unchanged file, or identical additions/deletions).
            # True content and path conflicts still leave unmerged index entries.
            git(isolated, "read-tree", "-m", "--aggressive", hint["source_base_tree"],
                hint["target_tree"], hint["source_head_tree"])
            if git(isolated, "ls-files", "--unmerged"):
                return {**result, "status": "REPLAY_CONFLICT"}
            tree = sha(isolated, "write-tree")
            if tree == hint["target_tree"]:
                return {**result, "status": "REPLAY_EMPTY_REVIEW_REQUIRED"}
            changes = git(isolated, "diff-tree", "--no-commit-id", "--raw",
                          "-z", "-r", "--no-renames", hint["target_tree"], tree, "--")
            if not supported_changes(changes):
                return {**result, "status": "REPLAY_UNSUPPORTED_CHANGE"}
            data = git(isolated, "diff", "--binary", "--full-index", "--no-ext-diff",
                       "--no-textconv", "--no-renames", "--no-color",
                       "--src-prefix=a/", "--dst-prefix=b/", hint["target_tree"], tree, "--")
            if not data:
                return result
            # Re-apply the exact emitted bytes to a second, clean index.
            # A matching tree is required, not merely successful git apply.
            patch = root / "replay.patch"
            patch.write_bytes(data)
            env["GIT_INDEX_FILE"] = str(root / "verify.index")
            git(isolated, "read-tree", hint["target_tree"])
            git(isolated, "apply", "--cached", "--binary", "--whitespace=nowarn", str(patch))
            if sha(isolated, "write-tree") != tree:
                return {**result, "status": "REPLAY_VERIFICATION_FAILED"}

            return {**result, "status": "REPLAY_PREPARED", "pr": hint["pr"],
                    "target": hint["target"], "target_head": hint["target_head"],
                    "source_head": hint["source_head"], "replay_tree": tree,
                    "patch_tree_verified": True,
                    "patch_sha256": hashlib.sha256(data).hexdigest(),
                    "patch_b64": base64.b64encode(data).decode("ascii")}
        except (OSError, ValueError, subprocess.SubprocessError):
            return result
