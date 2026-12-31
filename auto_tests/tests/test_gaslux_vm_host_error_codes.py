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


class PositionAwareConsole:
    """Console fake that resolves the earliest marker by byte position."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.buf = bytearray()
        self.sent = []

    def _feed(self):
        if self.chunks:
            self.buf.extend(self.chunks.pop(0))
            return True
        return False

    def read_until(self, patterns, timeout_s=0.0):
        while True:
            for pattern in patterns:
                if pattern in self.buf:
                    return pattern
            if not self._feed():
                raise TimeoutError("marker missing")

    def read_until_after(self, patterns, start_offset=0, timeout_s=0.0):
        while True:
            best_idx = -1
            best_pat = b""
            for pattern in patterns:
                idx = self.buf.find(pattern, start_offset)
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_pat = pattern
            if best_idx != -1:
                return best_pat, best_idx + len(best_pat)
            if not self._feed():
                raise TimeoutError("marker missing")

    def sendline(self, line):
        self.sent.append(line)


class TerminalFailureMarkerTimingTests(unittest.TestCase):
    """Terminal product failure markers before/after/alongside collector markers."""

    READY = b"GASLUX_COLLECTOR_WAIT=baseline:run-123"
    SHUTDOWN = b"GASLUX_SHUTDOWN_REQUEST=baseline"
    FAILURE = b"GASLUX_PRODUCT_FAILURE=code=compatibility-unexpected;message=test"
    ACK = b"GASLUX_COLLECTOR_ACK=baseline:run-123"

    def _run(self, chunks):
        console = PositionAwareConsole(list(chunks))
        with self.assertRaises(runner.WindowsProductTerminalFailure) as ctx:
            runner.request_windows_collector_phase(
                console, "baseline", "run-123", timeout_s=2, startup_timeout_s=2
            )
        self.assertEqual(
            runner.phase_error_code(ctx.exception), "windows_product_terminal_failure"
        )
        return console

    def test_failure_before_ready_marker(self):
        self._run([self.FAILURE + b"\n" + self.READY + b"\n"])

    def test_failure_alongside_ready_failure_first(self):
        self._run([self.FAILURE + b"\n" + self.READY + b"\n"])

    def test_failure_in_separate_chunk_after_ready(self):
        # ready arrives first (phase 1), then failure arrives (phase 2 shutdown wait).
        self._run([self.READY + b"\n", self.FAILURE + b"\n"])

    def test_failure_alongside_shutdown_marker(self):
        # ready first, then a chunk containing failure alongside shutdown.
        ready_chunk = self.READY + b"\n"
        console = PositionAwareConsole([ready_chunk])
        # Drive phase 1 manually by calling with chunks that include ready then failure+shutdown.
        console2 = PositionAwareConsole([ready_chunk, self.FAILURE + b"\n" + self.SHUTDOWN + b"\n"])
        with self.assertRaises(runner.WindowsProductTerminalFailure):
            runner.request_windows_collector_phase(
                console2, "baseline", "run-123", timeout_s=2, startup_timeout_s=2
            )

    def test_failure_before_collector_ack(self):
        # ready, then failure arrives before ACK.
        chunks = [self.READY + b"\n", self.FAILURE + b"\n"]
        self._run(chunks)

    def test_ready_first_then_failure_is_terminal(self):
        # Terminal product failure classification is deterministic regardless of
        # marker ordering: a product failure marker present alongside the ready
        # marker is classified as a terminal failure, not an ambiguous HarnessError.
        console = PositionAwareConsole([self.READY + b"\n" + self.FAILURE + b"\n"])
        with self.assertRaises(runner.WindowsProductTerminalFailure):
            runner.request_windows_collector_phase(
                console, "baseline", "run-123", timeout_s=2, startup_timeout_s=2
            )
        self.assertEqual(
            runner.phase_error_code(runner.WindowsProductTerminalFailure("x")),
            "windows_product_terminal_failure",
        )

    def test_failure_does_not_create_collector_success(self):
        # Ensure failure path does not send a collector request.
        console = PositionAwareConsole([self.FAILURE + b"\n" + self.READY + b"\n"])
        try:
            runner.request_windows_collector_phase(
                console, "baseline", "run-123", timeout_s=2, startup_timeout_s=2
            )
        except runner.WindowsProductTerminalFailure:
            pass
        self.assertEqual(console.sent, [])


if __name__ == "__main__":
    unittest.main()
