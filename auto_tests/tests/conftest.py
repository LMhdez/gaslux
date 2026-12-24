from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Fail the suite when a declared validation did not actually run."""

    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is None:
        return
    expected_cachy_skip = (
        "Skipped: requires the pinned CachyOS #314 checkout; exercised by the dedicated workflow"
    )
    expected_bzd_skip = (
        "Skipped: requires the pinned BZD-DEST-01 #267 checkout; "
        "exercised by the dedicated workflow"
    )
    skipped = [
        report
        for report in reporter.stats.get("skipped", ())
        if not (
            isinstance(report, pytest.CollectReport)
            and isinstance(report.longrepr, tuple)
            and (
                (
                    not os.environ.get("GASLUX_CACHY314_ROOT")
                    and Path(report.longrepr[0]).resolve()
                    == Path(__file__).with_name("test_cachy_bcd_682_independent_rca.py").resolve()
                    and report.longrepr[2] == expected_cachy_skip
                )
                or (
                    not os.environ.get("GASLUX_267_SOURCE")
                    and Path(report.longrepr[0]).resolve()
                    == Path(__file__).with_name("test_bzd_dest_01_cross_boundary.py").resolve()
                    and report.longrepr[2] == expected_bzd_skip
                )
            )
        )
    ]
    incomplete = {
        outcome: count
        for outcome, count in (
            ("skipped", len(skipped)),
            ("xfailed", len(reporter.stats.get("xfailed", ()))),
            ("xpassed", len(reporter.stats.get("xpassed", ()))),
        )
        if count
    }
    if incomplete:
        summary = ", ".join(f"{count} {outcome}" for outcome, count in incomplete.items())
        reporter.write_sep("=", f"Incomplete test outcomes are forbidden: {summary}")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture
def run_shell_function() -> Callable[[Path, str, str], subprocess.CompletedProcess[str]]:
    """Source one shell library and invoke one exported function with literal arguments."""

    def run(
        library: Path,
        function_name: str,
        *arguments: str,
    ) -> subprocess.CompletedProcess[str]:
        command = 'source "$1"; shift; function_name="$1"; shift; "$function_name" "$@"'
        return subprocess.run(
            ["bash", "-c", command, "bash", str(library), function_name, *arguments],
            check=False,
            capture_output=True,
            text=True,
        )

    return run
