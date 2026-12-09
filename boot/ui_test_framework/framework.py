"""
Test Case, Suite & Execution Runner Architecture
=================================================
Provides the core test execution harness, assertion context, failure artifact
capture, and rich reporting generation.
"""

import json
import os
import sys
sys.dont_write_bytecode = True
import time
import traceback
from typing import Callable, Dict, List, Optional, Tuple, TypeAlias
from PIL import Image

from .qemu import QemuSession, CrashAuditor
from .driver import BrowserDriver
from .assertions import VisualAssertions, Acid2Report, ImageDiffResult
from .server import UITestbedServer

DetailValue: TypeAlias = str | int | float | bool | None | List[str] | Dict[str, object]
DetailsMap: TypeAlias = Dict[str, DetailValue]


class TestResult:
    """Outcome of an individual test case execution."""

    def __init__(
        self,
        name: str,
        passed: bool,
        duration: float,
        message: str = "",
        details: Optional[DetailsMap] = None,
        screenshot_path: Optional[str] = None,
        error_trace: Optional[str] = None,
    ):
        self.name = name
        self.passed = passed
        self.duration = duration
        self.message = message
        self.details: DetailsMap = details or {}
        self.screenshot_path = screenshot_path
        self.error_trace = error_trace

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "passed": self.passed,
            "duration_sec": round(self.duration, 3),
            "message": self.message,
            "details": self.details,
            "screenshot_path": self.screenshot_path,
            "error_trace": self.error_trace,
        }


class TestReport:
    """Aggregated results and metrics for a test suite run."""

    def __init__(self, suite_name: str, results: List[TestResult], duration: float):
        self.suite_name = suite_name
        self.results = results
        self.duration = duration
        self.passed_count = sum(1 for r in results if r.passed)
        self.failed_count = sum(1 for r in results if not r.passed)
        self.total_count = len(results)
        self.all_passed = (self.failed_count == 0) and (self.total_count > 0)

    def print_summary(self) -> None:
        print("\n" + "=" * 78)
        print(f"  TEST SUITE RESULTS: {self.suite_name}")
        print("=" * 78)
        for idx, r in enumerate(self.results, 1):
            status = "✅ PASS" if r.passed else "❌ FAIL"
            time_str = f"({r.duration:.2f}s)"
            print(f"[{idx:2d}/{self.total_count:2d}] {status} {time_str} - {r.name}: {r.message}")
            if not r.passed and r.error_trace:
                for line in r.error_trace.strip().split("\n"):
                    print(f"       | {line}")

        print("-" * 78)
        status_text = "🎉 ALL TESTS PASSED" if self.all_passed else "❌ SUITE FAILED"
        print(f"Summary: {self.passed_count}/{self.total_count} Passed ({self.failed_count} Failed) in {self.duration:.2f}s | {status_text}")
        print("=" * 78 + "\n")

    def to_markdown(self) -> str:
        md = []
        md.append(f"# UI Test Report: {self.suite_name}\n")
        md.append(f"- **Status**: {'PASSED' if self.all_passed else 'FAILED'}")
        md.append(f"- **Total Tests**: {self.total_count}")
        md.append(f"- **Passed**: {self.passed_count}")
        md.append(f"- **Failed**: {self.failed_count}")
        md.append(f"- **Total Duration**: {self.duration:.2f}s\n")
        md.append("## Test Details\n")
        md.append("| # | Status | Test Name | Duration | Message |")
        md.append("|---|---|---|---|---|")
        for idx, r in enumerate(self.results, 1):
            st = "PASS" if r.passed else "FAIL"
            msg = r.message.replace("|", "\\|")
            md.append(f"| {idx} | {st} | `{r.name}` | {r.duration:.2f}s | {msg} |")
        return "\n".join(md)


class UITestCase:
    """Base test case class with assertion helpers and execution wrapper."""

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self.driver: Optional[BrowserDriver] = None
        self.session: Optional[QemuSession] = None
        self.server: Optional[UITestbedServer] = None
        self.assertions = VisualAssertions

    def setUp(self) -> None:
        """Hook executed before test."""
        pass

    def tearDown(self) -> None:
        """Hook executed after test."""
        pass

    def run_test(self) -> Tuple[bool, str, DetailsMap]:
        """Subclasses implement test logic here, returning (passed, message, details)."""
        raise NotImplementedError("Subclasses must implement run_test()")

    def execute(
        self,
        driver: BrowserDriver,
        session: QemuSession,
        server: UITestbedServer,
    ) -> TestResult:
        """Executes test case with setup, teardown, timing, and error handling."""
        self.driver = driver
        self.session = session
        self.server = server

        t0 = time.time()
        passed = False
        message = ""
        details: DetailsMap = {}
        error_trace: Optional[str] = None
        screenshot_path: Optional[str] = None

        try:
            self.setUp()
            passed, message, details = self.run_test()

            # Audit crashes after test execution
            crashes = session.audit_crashes()
            if crashes:
                passed = False
                message = f"Crash signature detected in kernel serial log: {crashes}"
                details["crashes"] = crashes

        except Exception as e:
            passed = False
            message = f"Exception occurred: {str(e)}"
            error_trace = traceback.format_exc()
        finally:
            try:
                self.tearDown()
            except Exception as teardown_exc:
                sys.stderr.write(f"[FRAMEWORK] tearDown error in {self.name}: {teardown_exc}\n")

        duration = time.time() - t0

        if not passed:
            # Capture failure artifact screenshot
            try:
                fail_img = session.capture_frame(f"fail_{self.name.replace(' ', '_')}")
                if fail_img:
                    screenshot_path = os.path.join(session.output_dir, f"fail_{self.name.replace(' ', '_')}.png")
            except OSError as cap_exc:
                sys.stderr.write(f"[FRAMEWORK] failure frame capture error in {self.name}: {cap_exc}\n")

        return TestResult(
            name=self.name,
            passed=passed,
            duration=duration,
            message=message,
            details=details,
            screenshot_path=screenshot_path,
            error_trace=error_trace,
        )


class UITestSuite:
    """Collection of test cases grouped into a logical test suite."""

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self.tests: List[UITestCase] = []

    def add_test(self, test_case: UITestCase) -> None:
        self.tests.append(test_case)

    def run(
        self,
        driver: BrowserDriver,
        session: QemuSession,
        server: UITestbedServer,
        on_test_complete: Optional[Callable[[TestResult], None]] = None,
    ) -> TestReport:
        """Executes all tests in the suite sequentially."""
        t0 = time.time()
        results: List[TestResult] = []

        for test in self.tests:
            result = test.execute(driver, session, server)
            results.append(result)
            if on_test_complete:
                on_test_complete(result)

        duration = time.time() - t0
        return TestReport(self.name, results, duration)


class UITestRunner:
    """Master test runner coordinating QEMU, HTTP server, and multiple test suites."""

    def __init__(
        self,
        project_root: str,
        port: int = 18080,
        output_dir: str = "/tmp/ui_test_artifacts",
    ):
        self.project_root = project_root
        self.port = port
        self.output_dir = output_dir
        self.suites: List[UITestSuite] = []

    def add_suite(self, suite: UITestSuite) -> None:
        self.suites.append(suite)

    def run_all(self, skip_build: bool = True) -> bool:
        """Executes all configured test suites against a live QEMU instance."""
        print("=" * 78)
        print("  HR-OS SERVO BROWSER - LIVE UI TEST FRAMEWORK & SUITES")
        print("=" * 78)
        print(f"  Root:       {self.project_root}")
        print(f"  Port:       {self.port}")
        print(f"  Output Dir: {self.output_dir}")
        print("=" * 78 + "\n")

        # 1. Start HTTP Testbed Server
        server = UITestbedServer(port=self.port)
        print(f"📡 Starting Testbed HTTP Server on port {self.port}...")
        if not server.start():
            print(f"❌ Failed to bind HTTP server to port {self.port}")
            return False
        print("✓ Testbed HTTP server online.\n")

        # 2. Start QEMU Session
        session = QemuSession(
            project_root=self.project_root,
            output_dir=self.output_dir,
        )
        print("⏳ Launching HR-OS QEMU Instance...")
        if not session.start():
            print("❌ Failed to launch QEMU instance or connect to monitor socket.")
            server.stop()
            return False
        print(f"✓ QEMU booted (PID {session.proc.pid if session.proc else 'unknown'}).\n")

        driver = BrowserDriver(session.mon)
        all_passed = True
        total_suites = len(self.suites)

        try:
            # Wait for initial reflow and desktop shell rendering
            print("🚀 Waiting for initial desktop compositor & browser window...")
            time.sleep(12.0)
            initial_frame = session.capture_frame("00_initial_desktop")
            if initial_frame:
                print("✓ Captured initial desktop screendump.")

            for s_idx, suite in enumerate(self.suites, 1):
                print(f"\n▶ Running Suite [{s_idx}/{total_suites}]: {suite.name} ({len(suite.tests)} tests)")
                report = suite.run(driver, session, server)
                report.print_summary()
                if not report.all_passed:
                    all_passed = False

                # Save suite report
                md_path = os.path.join(self.output_dir, f"report_{suite.name.replace(' ', '_').lower()}.md")
                with open(md_path, "w") as f:
                    f.write(report.to_markdown())

        finally:
            print("🛑 Shutting down QEMU and HTTP testbed server...")
            session.stop()
            server.stop()
            print("✓ Cleanup complete.\n")

        return all_passed
