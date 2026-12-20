# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Regression tests for the integration suite's Cargo runner."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import compare_test_threads as driver


class ThreadBenchmarkTests(unittest.TestCase):
    def test_uses_the_requested_pair_or_scales_the_thread_limit(self):
        with patch.dict(os.environ, RUST_TEST_THREADS="12"):
            self.assertEqual(driver.thread_counts(""), (6, 12))
            self.assertEqual(driver.thread_counts("4,8"), (4, 8))
        for value in ("1", "3,3", "0,2", "2,4,8", "half,all"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                driver.thread_counts(value)

    def test_real_libtest_runs_exact_baseline_and_five_alternating_pairs(self):
        with tempfile.TemporaryDirectory() as scratch:
            suite = Path(scratch) / "test suite"
            cases = "".join(f"#[test] fn case_{index}() {{}}\n" for index in range(4))
            cases += '#[test] #[ignore = "scheduled"] fn skipped() { panic!() }'
            subprocess.run(["rustc", "--test", "-", "-o", suite], input=cases, text=True, check=True)
            report = subprocess.check_output(
                [sys.executable, driver.__file__, suite, "--compare-threads", "4,8"],
                env=dict(os.environ, PRAXIS_BIN=sys.executable),
                text=True,
            )
        self.assertIn("baseline threads=1 tests=3", report)
        self.assertIn("warmup threads=4 tests=4", report)
        self.assertEqual(
            [line for line in report.splitlines() if line.startswith("pair")],
            [f"pair {pair} threads={threads} tests=4" for pair in range(1, 6)
             for threads in ((4, 8) if pair % 2 else (8, 4))],
        )
        self.assertEqual(report.count("failed runs=0/5"), 2)
        self.assertIn("Fastest passing configuration", report)

    def test_ignored_only_inventory_is_rejected(self):
        with patch.object(subprocess, "check_output", return_value="scheduled: test\n"):
            with self.assertRaisesRegex(ValueError, "no active tests"):
                driver.inventory("suite")

    def test_equal_case_counts_with_different_names_are_rejected(self):
        with patch.object(subprocess, "Popen") as launch, redirect_stdout(io.StringIO()):
            child = launch.return_value.__enter__.return_value
            child.communicate.return_value = ("test replacement ... ok\n", None)
            with self.assertRaisesRegex(ValueError, "inventory"):
                driver.measure("suite", 4, ["original"], "warmup")

    def test_failure_or_nonzero_exit_disqualifies_a_trial(self):
        for outcome, exit_code in (("FAILED", 101), ("ok", 1)):
            with self.subTest(outcome=outcome), patch.object(subprocess, "Popen") as launch:
                child = launch.return_value.__enter__.return_value
                child.communicate.return_value = (f"test case ... {outcome}\n", None)
                child.returncode = exit_code
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertFalse(driver.measure("suite", 4, ["case"], "pair 1").passed)

    def test_changed_proxy_invalidates_the_trial(self):
        with tempfile.TemporaryDirectory() as scratch:
            proxy = Path(scratch) / "praxis"
            proxy.touch()

            def replace_proxy(*args):
                proxy.write_text("rebuilt")
                return driver.Sample(1, 1, True)

            with patch.object(driver, "inventory", return_value=["case"]), patch.object(
                driver, "measure", side_effect=replace_proxy
            ):
                with self.assertRaisesRegex(ValueError, "proxy changed"):
                    driver.compare(Path(sys.executable), proxy, (4, 8))

    def test_faster_flaky_configuration_cannot_win(self):
        reliable = [driver.Sample(value, value * 2, True) for value in (5, 4, 7, 6, 100)]
        flaky = [driver.Sample(1, 1, index != 0) for index in range(5)]
        with redirect_stdout(io.StringIO()) as report:
            self.assertEqual(driver.summarize({4: reliable, 8: flaky}), 1)
        self.assertIn("threads=4 median elapsed=6.000s cpu=12.000s", report.getvalue())
        self.assertIn("failed runs=1/5", report.getvalue())
        self.assertIn("Fastest passing configuration: 4 threads", report.getvalue())
        with redirect_stdout(io.StringIO()) as report:
            self.assertEqual(driver.summarize({4: flaky, 8: flaky}), 1)
        self.assertIn("No configuration passed", report.getvalue())
