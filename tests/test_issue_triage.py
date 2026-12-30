# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Exercise the issue label guard without a token or network access."""

import json
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/issue-triage.yaml"
PENDING = "triage/needs-triage"
MILESTONE = {"__typename": "MilestonedEvent", "createdAt": "2026-05-04T10:00:00Z"}


class IssueTriageTests(unittest.TestCase):
    def setUp(self):
        self.event = {"action": "milestoned", "issue": {"labels": [], "milestone": {"number": 3}}}
        self.issue = {
            "milestone": {"number": 3},
            "labels": {"nodes": [], "pageInfo": {"hasNextPage": False}},
            "timelineItems": {"nodes": [MILESTONE], "pageInfo": {"hasNextPage": False}},
        }

    def test_first_milestone_can_accept_an_untriaged_issue(self):
        self.assertTrue(self.allows_update())
        self.issue["labels"]["nodes"] = [{"name": PENDING}, {"name": "bug"}]
        self.issue["timelineItems"]["nodes"].insert(0, {
            "__typename": "LabeledEvent", "label": {"name": PENDING}, "createdAt": "2026-05-03T09:00:00Z",
        })
        self.assertTrue(self.allows_update())

    def test_event_and_current_decisions_each_block_acceptance(self):
        for label in ("needs-discussion", "needs-proposal", "declined", "accepted"):
            for labels in (self.event["issue"]["labels"], self.issue["labels"]["nodes"]):
                with self.subTest(label=label, labels=labels):
                    labels.append({"name": f"triage/{label}"})
                    self.assertFalse(self.allows_update())
                    labels.clear()

    def test_rescheduling_and_withdrawn_approval_block_automatic_acceptance(self):
        events = self.issue["timelineItems"]["nodes"]
        events.append(MILESTONE)
        self.assertFalse(self.allows_update())
        events[0] = {"__typename": "UnlabeledEvent", "label": {"name": "triage/accepted"}}
        self.assertFalse(self.allows_update())

    def test_pending_at_or_after_scheduling_stays_pending(self):
        self.issue["labels"]["nodes"] = [{"name": PENDING}]
        self.assertFalse(self.allows_update())
        for timestamp in (MILESTONE["createdAt"], "2026-05-04T10:00:03Z"):
            self.issue["timelineItems"]["nodes"] = [
                MILESTONE, {"__typename": "LabeledEvent", "label": {"name": PENDING}, "createdAt": timestamp},
            ]
            self.assertFalse(self.allows_update())

    def test_opened_event_cannot_requeue_an_issue_that_moved_on(self):
        self.event = {"action": "opened", "issue": {"labels": [], "milestone": None}}
        self.assertFalse(self.allows_update())
        self.issue["milestone"] = None
        self.assertFalse(self.allows_update())
        self.issue["timelineItems"]["nodes"] = []
        self.assertTrue(self.allows_update())
        self.issue["labels"]["nodes"] = [{"name": "triage/accepted"}]
        self.assertFalse(self.allows_update())

    def test_stale_or_incomplete_data_never_grants_approval(self):
        for key in ("labels", "timelineItems"):
            self.issue[key]["pageInfo"]["hasNextPage"] = True
            self.assertFalse(self.allows_update())
            self.issue[key]["pageInfo"]["hasNextPage"] = False
        self.issue["timelineItems"]["nodes"] = []
        self.assertFalse(self.allows_update())
        self.issue["timelineItems"]["nodes"] = [MILESTONE]
        for milestone in (None, {"number": 4}):
            self.issue["milestone"] = milestone
            self.assertFalse(self.allows_update())

    def allows_update(self):
        script = WORKFLOW.read_text().split("        run: |\n", 1)[1].split("\n  triage:", 1)[0]
        with tempfile.TemporaryDirectory() as temp:
            event, output = Path(temp) / "event", Path(temp) / "output"
            event.write_text(json.dumps(self.event))
            subprocess.run(
                ["bash", "-c", "gh() { [[ $1 == api && $2 == graphql ]] && cat; }\n" + textwrap.dedent(script)],
                input=json.dumps({"data": {"node": self.issue}}),
                env={"GITHUB_EVENT_PATH": str(event), "GITHUB_OUTPUT": str(output), "ISSUE_ID": "fixture"},
                check=True,
                text=True,
            )
            decision = output.read_text().strip()
            self.assertIn(decision, ("update=true", "update=false"))
            return decision == "update=true"
