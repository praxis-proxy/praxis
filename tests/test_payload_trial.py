# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Keep the manual payload comparison complete and disjoint."""

import contextlib
import io
import subprocess
import unittest
from unittest import mock

import payload_trial as trial


class PayloadTrialTests(unittest.TestCase):
    def test_partition_covers_only_active_payload_tests(self):
        nested = "payload_fanout::iterative::nested"
        ignored = "payload_lifecycle::child: test\n"
        listing = "".join(f"{name}: test\n" for name in (nested, trial.FRAMES, trial.INSPECTION, "other::payload_case"))
        with mock.patch.object(subprocess, "check_output", side_effect=[listing + ignored, ignored]) as query:
            groups = trial.groups()
        self.assertIn("--ignored", query.call_args.args[0])
        self.assertEqual(groups["control"], {trial.FRAMES, trial.INSPECTION, nested})
        self.assertEqual(groups["resources"], {trial.FRAMES})
        self.assertEqual(groups["remaining"], {trial.INSPECTION, nested})

    def test_missing_workload_or_empty_filter_stops_before_execution(self):
        with mock.patch.object(trial, "inventory", side_effect=[{trial.FRAMES}, set()]):
            with self.assertRaises(ValueError):
                trial.groups()
        with mock.patch.object(subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                trial.run(set())
            process.assert_not_called()

    def run_frame_test(self, output, status=0):
        with mock.patch.object(subprocess, "Popen") as spawn:
            process = spawn.return_value.__enter__.return_value
            process.stdout = io.StringIO(output)
            process.wait.return_value = process.returncode = status
            with contextlib.redirect_stdout(io.StringIO()):
                trial.run({trial.FRAMES})
            self.assertIn("--exact", spawn.call_args.args[0])
            self.assertIn("--test-threads=1", spawn.call_args.args[0])

    def test_success_requires_every_selected_case_exactly_once(self):
        success = f"test {trial.FRAMES} ... ok\n"
        self.run_frame_test(success)
        for output in ("running 0 tests\n", success * 2, "test unexpected ... ok\n"):
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.run_frame_test(output)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_frame_test(success, status=1)
