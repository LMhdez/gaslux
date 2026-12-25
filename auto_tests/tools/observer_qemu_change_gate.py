"""Fail-closed change detection and required-check gate for Observer QEMU."""

import os
import re
import subprocess
import sys

RELEVANT_PATHS = (
    ".github/workflows/gaslux-dev-autonomy-ci.yml",
    ".github/workflows/observer-qemu-real-disk-readonly.yml",
    ".github/workflows/contracts-authenticated-destination-readonly.yml",
    ".github/workflows/auth-dest-128g-readonly.yml",
    ".github/workflows/auth-dest-342-346-canonical.yml",
    "auto_tests/tools/observer_qemu_change_gate.py",
    "auto_tests/tests/test_gaslux_dev_offline_selector.py",
    "auto_tests/tests/test_observer_qemu_real_disk_readonly.py",
    "auto_tests/tests/test_authenticated_destination_readonly.py",
    "auto_tests/tests/test_auth_dest_128g_readonly.py",
    "auto_tests/tests/test_observer_host_fd_safety_fixes.py",
    "auto_tests/tests/test_observer_host_fd_dev_integration.py",
    "auto_tests/tests/test_guest_transport_peer_boundary.py",
    "auto_tests/tests/test_distribution_capabilities.py",
    "auto_tests/test_destination_337_partial_pread_red.py",
    "auto_tests/test_destination_337_fd_digest.py",
    "auto_tests/installer_observer",
    "assets/live/libertix_disk_identity_gate.py",
    "auto_tests/conftest.py",
    "auto_tests/tests/conftest.py",
    "auto_tests/__init__.py",
    "auto_tests/tools/__init__.py",
    "auto_tests/tests/__init__.py",
    "assets/__init__.py",
    "assets/live/__init__.py",
    "auto_tests/pyproject.toml",
    "conftest.py",
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "tox.ini",
    "schemas",
    "docs/AUTHENTICATED_DESTINATION_READONLY.md",
    "docs/AUTH_DEST_128G_READONLY.md",
    "docs/AUTH_DEST_342_346_CANONICAL.md",
    "docs/distro-backends/SHARED_CONTRACTS.md",
    "docs/OBSERVER_QEMU_REAL_DISK_FD_READONLY.md",
    "docs/CI_VM_EVIDENCE_INDEX.md",
)


def qemu_required(event, pr_base, push_before):
    base = {"pull_request": pr_base, "push": push_before}.get(event, "")
    if not re.fullmatch(r"[0-9a-f]{40}", base) or base == "0" * 40:
        return True
    try:
        common = subprocess.run(
            ["git", "merge-base", "--is-ancestor", base, "HEAD"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=False,
        )
        if common.returncode != 0:
            return True
        changed = subprocess.run(
            ["git", "diff", "--name-only", "-z", "--no-renames", base, "HEAD", "--"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=False,
        )
        if changed.returncode != 0 or not changed.stdout.endswith(b"\0"):
            return True
        paths = changed.stdout[:-1].split(b"\0")
        if all(path.startswith(b"docs/") and path.endswith(b".md") for path in paths):
            return False
        diff = subprocess.run(
            [
                "git",
                "diff",
                "--quiet",
                "--no-renames",
                base,
                "HEAD",
                "--",
                *(f":(top,literal){path}" for path in RELEVANT_PATHS),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=False,
        )
        return diff.returncode != 0
    except (OSError, subprocess.TimeoutExpired):
        return True


def gate_allows(change_result, required, qemu_result):
    return change_result == "success" and (required, qemu_result) in {
        ("true", "success"),
        ("false", "skipped"),
    }


def main():
    if sys.argv[1:] == ["--verify-gate"]:
        if not gate_allows(
            os.getenv("CHANGE_RESULT", ""),
            os.getenv("QEMU_REQUIRED", ""),
            os.getenv("OBSERVER_QEMU_RESULT", ""),
        ):
            raise SystemExit("Observer QEMU gate refused missing, failed, or unexpected results")
    elif not sys.argv[1:]:
        required = qemu_required(
            os.getenv("GITHUB_EVENT_NAME", ""),
            os.getenv("PR_BASE_SHA", ""),
            os.getenv("PUSH_BEFORE_SHA", ""),
        )
        print(f"required={str(required).lower()}")
    else:
        raise SystemExit("unexpected arguments")


if __name__ == "__main__":
    main()
