"""Investigations follow the reviewed claim regardless of target, route or source ID."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from test_live_verification import put
from live_investigation import PLAN, assignment_cases, initialize, pending, reviewed_plan


def complete(data, environment="browser"):
    initialize(data)
    path = Path(data["workspace"]) / PLAN
    plan = json.loads(path.read_text())
    for row in plan["investigations"]:
        row.update(environment=environment, environment_reason="Independent session with a control.")
        for req in row["requirements"]:
            if not req["expected"]:
                req["expected"] = "measured " + req["property"]
    put(path, plan)
    return reviewed_plan(data)


class Investigation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = "audit:Z-42"
        self.data = {"application": "lab", "workspace": temp.name, "run": "abc", "endpoints": [],
                     "reviewed_evidence": {self.key: {"review": {"joint_conditions": {"reason": "Two owners"}}}},
                     "cases": [{"id": self.key, "title": "Script execution on privileged login",
                                "attacker": {"starting_access": "reader"}, "transitions": [{"id": "T1"}],
                                "conditions": ["shared inbox"], "baseline_ids": ["F-12"]}]}
        self.plan = complete(self.data)

    def test_requirements_follow_conditions_and_transitions(self):
        row, = self.plan["investigations"]
        self.assertEqual(len(pending(self.plan)), 8)
        row["facts"] = ["review/joint_conditions/reason"]
        put(self.root / PLAN, self.plan)
        brief, = assignment_cases(self.data, reviewed_plan(self.data), [self.key])
        self.assertEqual(brief["investigation"]["facts"], {"review/joint_conditions/reason": "Two owners"})
        self.assertEqual(assignment_cases(self.data, self.plan, ["audit:F-12"]), [])
        self.data["cases"][0].update(id="audit:T7")
        self.data["reviewed_evidence"]["audit:T7"] = self.data["reviewed_evidence"][self.key]
        self.data.update(application="other", endpoints=[{"url": "https://example.test/other"}])
        self.assertEqual(complete(self.data)["investigations"][0]["requirements"], row["requirements"])

    def test_no_scope_growth_weaker_authority_or_silent_omissions(self):
        for change in ({"environment": "http"}, {"requirements": []}, {"case": "audit:F-12"},
                       {"facts": ["../../elsewhere"]}, {"environment_reason": " "}):
            put(self.root / PLAN, dict(self.plan, investigations=[dict(self.plan["investigations"][0], **change)]))
            with self.assertRaises(ValueError):
                reviewed_plan(self.data)
        self.plan["investigations"][0]["requirements"][0]["expected"] = "admin"
        put(self.root / PLAN, self.plan)
        with self.assertRaisesRegex(ValueError, "changed proof"):
            reviewed_plan(self.data)
