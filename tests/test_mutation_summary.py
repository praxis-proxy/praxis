# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

"""Regression checks for interrupted mutation shards and the score ratchet."""

import io
import json
import tempfile
import unittest
from pathlib import Path

from mutation_summary import summarize


class MutationSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.shard = self.root / "mutants-shard-0"
        self.shard.mkdir()
        self.plan = [{"name": "first"}, {"name": "second"}]
        self.report = {
            "end_time": "2026-12-14T18:48:23Z", "total_mutants": 2,
            "outcomes": [{"scenario": "Baseline", "summary": "Success"}] + [
                {"scenario": {"Mutant": mutant}, "summary": verdict}
                for mutant, verdict in zip(self.plan, ("CaughtMutant", "Timeout"))
            ],
        }

    def score(self, minimum=100, timeout_cap=1, shards=1):
        (self.shard / "mutants.json").write_text(json.dumps(self.plan))
        (self.shard / "outcomes.json").write_text(json.dumps(self.report))
        output = io.StringIO()
        summarize(self.root, shards, {"min_kill_ratio": minimum, "max_timeout": timeout_cap}, output)
        return output.getvalue()

    def test_complete_campaign_scores_only_caught_and_missed(self):
        self.assertIn("Kill ratio: 100%", self.score())
        with self.assertRaisesRegex(ValueError, "ratchet failed"):
            self.score(timeout_cap=0)
        self.report["outcomes"][2]["summary"] = "MissedMutant"
        with self.assertRaisesRegex(ValueError, "kill ratio 50%"):
            self.score()

    def test_cancelled_and_missing_shards_fail(self):
        with self.assertRaises(FileNotFoundError):
            self.score(shards=2)
        self.report["end_time"] = None
        with self.assertRaisesRegex(ValueError, "did not finish"):
            self.score()

    def test_failed_baseline_fails_even_with_end_time(self):
        self.report["outcomes"][0]["summary"] = "Failure"
        with self.assertRaisesRegex(ValueError, "baseline failed"):
            self.score()

    def test_equal_counts_with_a_missing_planned_mutant_fail(self):
        self.report["outcomes"][2]["scenario"] = {"Mutant": self.plan[0]}
        with self.assertRaisesRegex(ValueError, "planned mutants"):
            self.score()
