#!/usr/bin/env python3
"""Regression tests for host-defined lifecycle diagnostic codes."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner


class HostLifecycleErrorCodesTests(unittest.TestCase):
    def test_true_value_error_maps_to_invalid_phase_value(self):
        self.assertEqual(runner.phase_error_code(ValueError("bad phase")), "invalid_phase_value")

    def test_generic_harness_error_maps_to_phase_harness_error(self):
        self.assertEqual(runner.phase_error_code(runner.HarnessError("protocol")), "phase_harness_error")

    def test_harness_error_code_keyword_is_preserved_when_valid(self):
        exc = runner.HarnessError("protocol", code="windows_product_terminal_failure")
        self.assertEqual(runner.phase_error_code(exc), "windows_product_terminal_failure")

    def test_windows_product_terminal_failure_maps_to_host_code(self):
        exc = runner.WindowsProductTerminalFailure("terminal")
        self.assertEqual(runner.phase_error_code(exc), "windows_product_terminal_failure")

    def test_windows_collector_failed_or_deferred_maps_to_host_code(self):
        exc = runner.WindowsCollectorFailedOrDeferred("deferred")
        self.assertEqual(runner.phase_error_code(exc), "windows_collector_failed_or_deferred")

    def test_product_failure_marker_is_terminal(self):
        class FakeConsole:
            def __init__(self, chunks):
                self.chunks = iter(chunks)
                self.buf = bytearray()
                self.sent = []

            def read_until(self, patterns, timeout_s):
                self.buf.extend(next(self.chunks, b""))
                for pattern in patterns:
                    if pattern in self.buf:
                        return pattern
                raise TimeoutError("marker missing")

            def sendline(self, line):
                self.sent.append(line)

        ready = b"GASLUX_COLLECTOR_WAIT=baseline:run-123\n"
        failure = b"GASLUX_PRODUCT_FAILURE=code=compatibility-unexpected;message=test\n"
        console = FakeConsole([ready, failure])
        with self.assertRaises(runner.WindowsProductTerminalFailure) as ctx:
            runner.request_windows_collector_phase(console, "baseline", "run-123", timeout_s=2)
        self.assertEqual(runner.phase_error_code(ctx.exception), "windows_product_terminal_failure")


if __name__ == "__main__":
    unittest.main()
