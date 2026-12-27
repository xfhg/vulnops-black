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


class Assignment(unittest.TestCase):
    def setUp(self):
        from test_live_engines import FakeHost, make_data
        from live_assignments import bind
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = make_data(temp.name, "direct", run="20261227T000000Z-0abcdef01234")
        self.key = "audit:Z-42"
        self.data.update(mode="verify", cases=[dict(id=self.key, title="Peer record")],
                         reviewed_evidence={self.key: {}})
        self.host = FakeHost(temp.name, self.data)
        self.work = Path(self.data["workspace"])
        self.plan = complete(self.data)
        self.history = bind(self.data, self.host.state)
        self.helper = "helpers/probe.py"
        (self.work / "helpers").mkdir()
        (self.work / self.helper).write_text("print('synthetic')")

    def record(self, observation, **extra):
        from live_replay import replay
        value = {"outcome": "reproduced", "observation": observation,
                 "response_urls": [self.host.endpoint], **extra}
        return replay(self.data, self.host, self.helper, runner=lambda *a, **k: (0, json.dumps(value).encode()))

    def test_large_proof_and_missing_page(self):
        from live_bundle import load_records
        from live_replay import bounded_process
        import os
        import sys
        _, raw = bounded_process([sys.executable, "-c", "print('x'*400000)"], env=os.environ.copy())
        self.assertEqual(len(raw), 400001)
        receipt = self.record(raw.decode())
        self.assertFalse(receipt["limitation"])
        self.assertGreater(len(receipt["parts"]), 1)
        self.assertIn(receipt["id"], load_records(self.data, self.host.state)["replays"])
        path = self.host.state / "runs" / self.data["run"] / receipt["parts"][0]["path"]
        path.unlink()
        with self.assertRaises(ValueError):
            load_records(self.data, self.host.state)
        bad = self.record("prefix", parts=[{"path": "evidence/missing.json", "index": 2, "sha256": "0"*64}])
        self.assertTrue(bad["limitation"])
        self.assertEqual(bad["result"]["outcome"], "unresolved")

    def test_bound_plan_and_sticky_cancellation(self):
        from live_assignments import bind
        from live_supervisor import cancel_run
        plan = dict(self.plan)
        plan["investigations"][0]["question"] = "Another question"
        put(self.work / PLAN, plan)
        with self.assertRaisesRegex(ValueError, "frozen"):
            bind(self.data, self.host.state)
        cancel_run(self.data["run"], self.host.state)
        with self.assertRaisesRegex(ValueError, "cancelled"):
            bind(self.data, self.host.state)

    def observed(self, **replace):
        checks = [dict(case=self.key, requirement=r["id"], value=r["expected"], evidence="fixture measurement")
                  for r in self.plan["investigations"][0]["requirements"]]
        return dict({"fresh_session": True, "method": "browser", "control": "negative control",
                     "observed": "marker set in independent session", "browser_marker": True, "impact": "other",
                     "checks": checks, "state_changes": []}, **replace)

    def test_require_actual_identity_environment_and_impact(self):
        from live_proof import reconcile
        from live_bundle import load_records
        for error in ("identity", "method", "control", "marker", "impact", "omitted", "success"):
            with self.subTest(error=error):
                evidence = self.observed()
                if error == "identity":
                    evidence["checks"][1]["value"] = "ordinary reader"
                if error == "method":
                    evidence["method"] = "http"
                if error == "control":
                    evidence["control"] = " "
                if error == "marker":
                    evidence["browser_marker"] = False
                if error == "omitted":
                    evidence["checks"].pop()
                rid = self.record(json.dumps(evidence))["id"]
                bundle = load_records(self.data, self.host.state)
                row = dict(cases=[self.key], replays=[rid], observation="observed change", outcome="reproduced")
                bundle["case_replays"] = [row]
                if error != "impact":
                    row["assessment"] = {"replay": rid, "effect": "other"}
                if error == "success":
                    reconcile(self.data, [row], bundle)
                    self.assertEqual(row["method"], "browser")
                    self.assertTrue(all(r["status"] == "proven" for r in bundle["verification_coverage"]))
                else:
                    with self.assertRaises(ValueError):
                        reconcile(self.data, [row], bundle)

    def test_contradiction_requires_matching_conditions_and_measured_control(self):
        from live_proof import review_attempt
        evidence = self.observed(browser_marker=False)
        evidence["checks"][-1]["value"] = "denied"
        def review():
            receipt = self.record(json.dumps(evidence))
            receipt["result"]["outcome"] = "contradicted"
            return review_attempt(self.history, self.plan["investigations"][0], receipt, "contradicted")
        with self.assertRaisesRegex(ValueError, "control"):
            review()
        evidence["effective_control"] = True
        self.assertEqual(review()[-1]["status"], "contradicted")
        evidence["checks"][0]["value"] = "unknown"
        with self.assertRaisesRegex(ValueError, "prerequisites"):
            review()
