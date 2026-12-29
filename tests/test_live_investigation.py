"""Investigations follow the reviewed claim regardless of target, route or source ID."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_live_verification import put
from live_contract import digest
from live_investigation import PLAN, assignment_cases, initialize, pending, reviewed_plan


def write_event(host, data, rid, event):
    path = host.state / "runs" / data["run"] / "witness" / (rid + ".json")
    put(path, event)
    path.chmod(0o600)


def complete(data, environment="browser"):
    initialize(data)
    path = Path(data["workspace"]) / PLAN
    plan = json.loads(path.read_text())
    for row in plan["investigations"]:
        row.update(environment=environment, environment_reason="Independent session with a control.")
        if data["cases"][0].get("attack_summary") == "A writer changes the record for a peer.":
            row["paths"] = [dict(id="edit", sources=["case/attack_summary"], actor="writer",
                                 authority="peer", event="changes the record", requires=[])]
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
        self.data.update(mode="verify", cases=[dict(id=self.key, title="Peer record",
                         attack_summary="A writer changes the record for a peer.")],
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
        def runner(data, host, argv, **kwargs):
            if observation.startswith("{"):
                rid = data["_replay_id"]
                proof = json.loads(observation)
                event = dict(fresh_session=True, run=data["run"], assignment=data["run"], replay=rid, cases=[self.key],
                             url=self.host.endpoint, session="visit", control_session="control",
                             identity=dict(session="visit", authority="peer", url=self.host.endpoint),
                             measurements=[{k: c[k] for k in ("case", "requirement", "value")} for c in proof["checks"]],
                             actor="writer", authority="peer", event="changes the record", state="measured state",
                             method="browser", control="negative control", observed="marker set in independent session",
                             state_changes=[], impact="other", browser_marker=proof.get("browser_marker"),
                             related=[digest(r) for r in proof.get("related", [])])
                if "effective_control" in proof:
                    event.update(effective_control=True)
                write_event(host, data, rid, event)
            return 0, json.dumps(value).encode()
        return replay(self.data, self.host, self.helper, runner=runner)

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

    def test_post_replay_witness_edit_blocks_publication_and_ledger_edits_cannot_prove_a_case(self):
        from live_bundle import load_records
        from live_proof import reconcile
        rid = self.record(json.dumps(self.observed(browser_marker=True)))["id"]
        put(self.work / "verification-coverage.json", [{"status": "proven", "case": "invented"}])
        bundle = load_records(self.data, self.host.state)
        row = dict(cases=[self.key], replays=[rid], outcome="reproduced", observation="measured",
                   assessment=dict(replay=rid, effect="other"))
        bundle["case_replays"] = [row]
        reconcile(self.data, [row], bundle)
        self.assertEqual({x["case"] for x in bundle["verification_coverage"]}, {self.key})
        path = self.host.state / "runs" / self.data["run"] / "witness" / (rid + ".json")
        put(path, dict(json.loads(path.read_text()), authority="other"))
        with self.assertRaisesRegex(ValueError, "changed after replay"):
            load_records(self.data, self.host.state)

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
                     "checks": checks, "state_changes": [], "path": "edit", "session": "visit"}, **replace)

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


    def test_exclusion_requires_alternatives_and_respects_partial_proof(self):
        from live_gaps import close_gaps
        row = dict(cases=[self.key], disposition="safety_excluded", outcome="unresolved",
                   observation="Partial read only.", next_step="Supply disposable state.")
        bundle = {"history": self.history}
        with self.assertRaisesRegex(ValueError, "restriction"):
            close_gaps(self.data, [row], bundle)
        review = dict(case=self.key, restriction="No writes", missing="Effect on state",
                      alternatives=[dict(method="Disposable state", decision="viable", reason="Copy", replays=[])])
        put(self.work / "exclusions.json", [review])
        with self.assertRaisesRegex(ValueError, "viable"):
            close_gaps(self.data, [row], bundle)
        review["alternatives"][0].update(decision="unavailable", reason="No disposable tenant")
        put(self.work / "exclusions.json", [review])
        close_gaps(self.data, [row], bundle)
        self.assertEqual(bundle["gaps"]["decisions"][0]["restriction_review"], review)


    def test_related_lead_deduplication_and_fresh_source_admission(self):
        import hashlib
        from live_bundle import load_records
        from live_related import discoveries, source_leads
        from live_handoff import admit
        from live_contract import atomic_json
        fact = dict(case=self.key, effect="Unauthorised delegation", authority="peer",
                    consequence="new delegated role", impact="privileged_access")
        rid = self.record(json.dumps(self.observed(related=[fact])))["id"]
        bundle = load_records(self.data, self.host.state)
        row = dict(case=self.key, effect=fact["effect"], relationship="additional_consequence",
                   reason="The original write also changes the role.", title="Linked impact", observations=[],
                   replays=[rid], source_locations=[])
        path = self.work / "related-discoveries.json"
        put(path, [row, row])
        found = discoveries(self.data, bundle)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["service_risk"], "high")
        root = Path(self.data["harness_root"])
        pub = root / "scans/shop/live-verifications" / self.data["run"]
        report = dict(application="shop", run=self.data["run"], execution_kind="live-verification",
                      publication_status="complete", related_discoveries=found)
        content = atomic_json(pub / "results.json", report)
        leads = source_leads(report, hashlib.sha256(content).hexdigest())
        put(pub / "source-review-leads.json", leads)
        index = admit(root, root / "fresh", dict(run_id="fresh", repo_id="shop"))
        self.assertEqual(index["leads"], leads["leads"])
        self.assertEqual((pub / "results.json").read_bytes(), content)
        leads["leads"][0]["claim"] = "changed"
        put(pub / "source-review-leads.json", leads)
        with self.assertRaisesRegex(ValueError, "differ"):
            admit(root, root / "fresh-2", dict(run_id="fresh-2", repo_id="shop"))
        for change in ({"relationship": "unrelated"}, {"effect": "unobserved"}, {"case": "different"}):
            put(path, [dict(row, **change)])
            with self.assertRaises(ValueError):
                discoveries(self.data, bundle)


class Paired(unittest.TestCase):
    def setUp(self):
        from test_live_engines import FakeHost, make_data, Clock
        self.clock = Clock()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = make_data(temp.name, "both", run="20261227T000000Z-0abcdef01234")
        self.key = "audit:Z-42"
        self.data.update(mode="verify", cases=[dict(id=self.key, title="Peer record",
                         attack_summary="A writer changes the record for a peer.")],
                         reviewed_evidence={self.key: {"review": {"status": "needs_environment"}}})
        self.host = FakeHost(temp.name, self.data)
        self.work = Path(self.data["workspace"])
        self.plan = complete(self.data)
        self.goals = []
        from live_api import Artex, AntiFox
        for client, api in zip(self.host.clients.values(), (Artex, AntiFox)):
            original = client.create
            def create(data, profile, client=client, api=api, original=original):
                original(data, profile)
                self.goals.append(api("http://fixture.invalid", "test").create_body(data, profile)["goal"])
                client.native["id"] = str(6 + len(self.goals))
                return client.native["id"]
            client.create = create

    def execute(self, follow=False):
        from live_gaps import dispatch
        from live_supervisor import execute
        def run(*args, **kwargs):
            return execute(*args, **kwargs, monotonic=self.clock.monotonic,
                           wall_time=self.clock.wall, sleep=self.clock.sleep)
        return dispatch(self.data, self.host, follow=follow, execute_task=run)

    def request(self, parent, question, evidence):
        gap = dict(case=self.key, requirement="R2", changed="private engine conclusion",
                   question=question, approach="Check another identity", state="Clean copy",
                   evidence=evidence, facts=["review/status"])
        put(self.work / "continuation.json", dict(parent=parent, gaps=[gap]))

    def test_new_question_always_runs_a_full_blind_pair_once(self):
        from live_bundle import load_records
        first = self.execute()
        self.request(first["assignment"], "Which authority applied?", ["artex:7:19"])
        second = self.execute(True)
        self.assertEqual(self.execute(True), second)
        self.request(second["assignment"], "Which state persisted?", ["antifox:10:41"])
        third = self.execute(True)
        self.assertEqual(len({x["assignment"] for x in (first, second, third)}), 3)
        records = load_records(self.data, self.host.state)
        self.assertEqual([r["engine"] for r in records["receipts"]], ["artex", "antifox"] * 3)
        self.assertEqual(len(records["observations"]), 6)
        self.assertEqual(self.goals[::2], self.goals[1::2])
        self.assertIn("Which authority", self.goals[2])
        self.assertNotIn("private engine", "".join(self.goals))
        self.assertNotIn("artex:7:19", "".join(self.goals))
        self.request(first["assignment"], "Which authority applied?", ["artex:7:19"])
        self.assertEqual(self.execute(True), second)
        self.assertEqual(len(self.goals), 6)

    def test_prior_fact_is_required_for_engine_credit(self):
        from live_metrics import contributions, telemetry
        from live_bundle import load_records
        from live_replay import replay
        self.execute()
        path = self.work / "helpers/independent.py"
        path.parent.mkdir()
        path.write_text("print('synthetic')")
        checks = [dict(case=self.key, requirement=r["id"], value=r["expected"], evidence="Fixture control")
                  for r in self.plan["investigations"][0]["requirements"]]
        evidence = dict(method="browser", fresh_session=True, observed="peer", control="owner", state_changes=[],
                        session="visit", path="edit",
                        checks=checks, browser_marker=True, impact="other")
        value = {"outcome": "reproduced", "observation": json.dumps(evidence), "response_urls": [self.host.endpoint]}
        def runner(data, host, argv, **kwargs):
            rid = data["_replay_id"]
            event = dict(fresh_session=True, run=data["run"], assignment=data["run"], replay=rid, cases=[self.key],
                         url=self.host.endpoint, session="visit", control_session="control",
                         identity=dict(session="visit", authority="peer", url=self.host.endpoint),
                         measurements=[{k: c[k] for k in ("case", "requirement", "value")} for c in checks],
                         actor="writer", authority="peer", event="changes the record", state="measured state",
                         method="browser", control="owner", observed="peer", state_changes=[],
                         impact="other", browser_marker=True)
            write_event(host, data, rid, event)
            return 0, json.dumps(value).encode()
        receipt = replay(self.data, self.host, "helpers/independent.py", runner=runner)
        bundle = load_records(self.data, self.host.state)
        oid, rid = "artex:7:19", receipt["id"]
        from live_proof import reconcile
        bundle["case_replays"] = [dict(cases=[self.key], replays=[rid])]
        reconcile(self.data, [dict(cases=[self.key], outcome="reproduced", observation="peer",
                                   assessment=dict(replay=rid, effect="other"))], bundle)
        bundle["reviews"] = [dict(observation_id=oid, cases=[self.key], replays=[rid], outcome="reproduced")]
        row = dict(observation_id=oid, case=self.key, requirement="R2", replay=rid,
                   fact="Fixture control", reason="Identifies the control path.")
        put(self.work / "contributions.json", [row])
        self.assertEqual(contributions(self.data, bundle)[0]["engine"], "artex")
        bundle["reviews"][0].update(outcome="unresolved", replays=[])
        with self.assertRaisesRegex(ValueError, "contribution"):
            contributions(self.data, bundle)
        bundle["related"] = [dict(outcome="reproduced", observations=[oid], origins=[dict(case=self.key)], replays=[rid])]
        self.assertEqual(contributions(self.data, bundle)[0]["task"], "7")
        for change in (dict(fact="other"), dict(observation_id="antifox:8:41")):
            put(self.work / "contributions.json", [dict(row, **change)])
            with self.assertRaises(ValueError):
                contributions(self.data, bundle)
        self.assertIsNone(telemetry(self.data)["target_requests"])
        put(self.work / "resource-metrics.json", dict(run=self.data["run"], source="operator", target_errors=-1))
        with self.assertRaises(ValueError):
            telemetry(self.data)

    def test_gateway_failure_preserves_both_unstarted_tasks(self):
        from live_bundle import load_records
        def fail():
            raise RuntimeError("unavailable")
        self.host.check_gateway = fail
        self.assertEqual([r["status"] for r in self.execute()["engines"]], ["not_started"] * 2)
        self.assertEqual(len(load_records(self.data, self.host.state)["receipts"]), 2)
        self.assertFalse(self.goals)

    def test_foreign_reference_cleanup_and_stop(self):
        from live_supervisor import cancel_run, recover_orphans
        first = self.execute()
        self.request(first["assignment"], "What happened?", ["artex:7:999"])
        with self.assertRaisesRegex(ValueError, "foreign"):
            self.execute(True)
        self.host.cleanup_error = "artex"
        self.request(first["assignment"], "What happened?", [])
        second = self.execute(True)
        self.assertEqual([r["status"] for r in second["engines"]], ["cleanup_failed", "not_started"])
        self.request(second["assignment"], "Another?", [])
        with self.assertRaisesRegex(RuntimeError, "containment"):
            self.execute(True)
        self.host.cleanup_error = None
        with self.assertRaisesRegex(RuntimeError, "input unavailable"):
            recover_orphans(self.host)
        self.assertTrue((self.host.state / "cleanup-pending.json").is_file())
        with patch("live_supervisor.prepared", return_value=self.data):
            recover_orphans(self.host)
        self.assertFalse((self.host.state / "cleanup-pending.json").exists())
        self.execute(True)
        cancel_run(self.data["run"], self.host.state)
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.execute(True)
        self.assertEqual(len(self.goals), 5)
