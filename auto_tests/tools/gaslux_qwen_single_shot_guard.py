#!/usr/bin/env python3
"""Fail-closed preparation guard; this command never starts inference."""

import os
from pathlib import Path
import re
import stat
import subprocess
import sys

REPOSITORY = "LMhdez/gaslux"
BRANCH = "refs/heads/codex/gaslux-autonomous-oneshot-01"
DEV = "refs/heads/dev"
SHA = re.compile(r"[0-9a-f]{40}\Z")


def scratch_path(env):
    try:
        if sys.platform != "linux" or os.geteuid() == 0:
            raise ValueError
        workspace = Path(env["GITHUB_WORKSPACE"])
        if (not workspace.is_absolute() or workspace.resolve(strict=True) != workspace
                or Path.cwd().resolve(strict=True) != workspace):
            raise ValueError
        scratch = workspace / ".gaslux-qwen-scratch"
        info = scratch.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or scratch.resolve(strict=True) != scratch
                or not os.access(scratch, os.W_OK | os.X_OK)
                or any(env.get(name) != str(scratch) for name in ("TMPDIR", "TMP", "TEMP"))):
            raise ValueError
        return str(scratch)
    except (KeyError, OSError, ValueError):
        raise ValueError("SINGLE_SHOT_SCRATCH_REJECTED") from None


def admitted_context(env, checkout):
    head = env.get("INPUT_HEAD", "")
    dev = env.get("INPUT_DEV", "")
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REPOSITORY") != REPOSITORY
            or env.get("GITHUB_REF") != BRANCH
            or env.get("GITHUB_ACTOR") != "LMhdez"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("INPUT_PREPARE") != "true"
            or not SHA.fullmatch(head)
            or not SHA.fullmatch(dev)
            or env.get("GITHUB_SHA") != head
            or checkout != head):
        raise ValueError("SINGLE_SHOT_CONTEXT_REJECTED")
    return head, dev


def check_refs(output, head, dev):
    refs = {}
    for line in output.splitlines():
        parts = line.split("\t")
        if (len(parts) != 2 or not SHA.fullmatch(parts[0])
                or parts[1] not in (BRANCH, DEV) or parts[1] in refs):
            raise ValueError("SINGLE_SHOT_REF_REJECTED")
        refs[parts[1]] = parts[0]
    if refs != {BRANCH: head, DEV: dev}:
        raise ValueError("SINGLE_SHOT_REF_REJECTED")


def prepare(env, checkout, refs):
    head, dev = admitted_context(env, checkout)
    check_refs(refs, head, dev)
    # Linux sandbox validation and isolated model provisioning are still pending.
    raise ValueError("SINGLE_SHOT_TMP_POLICY_BLOCKED")


def main():
    scratch = scratch_path(os.environ)
    git_env = {"PATH": os.defpath, "GIT_TERMINAL_PROMPT": "0",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "TMPDIR": scratch, "TMP": scratch, "TEMP": scratch}
    checkout = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True, timeout=10, env=git_env
    ).strip()
    admitted_context(os.environ, checkout)
    refs = subprocess.check_output(
        ["git", "-c", "credential.helper=", "ls-remote", "--heads",
         "https://github.com/LMhdez/gaslux.git", BRANCH, DEV],
        text=True, timeout=30, env=git_env,
    )
    prepare(os.environ, checkout, refs)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, ValueError) else "SINGLE_SHOT_PREFLIGHT_ERROR",
              file=sys.stderr)
        sys.exit(1)
