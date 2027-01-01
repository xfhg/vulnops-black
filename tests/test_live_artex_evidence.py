"""Orders API regressions. Reconstruct the two sanitized retained 0.7.1 task shapes."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_api import APIError, TaskMismatch
from live_artex_evidence import collect_artex_evidence
from live_bundle import stage_sidecars
from live_contract import checked_publication, digest, locks
from live_risk import reporting, report_lines
from live_supervisor import collect_owned, new_receipt


RUNS = {"1": "20261228T190937Z-e6e544f1c6f8", "2": "20261228T192822Z-c5d8a31daec7"}
PRIVATE = "private-orders-marker"
ROWS = {
    "1": [(12, "idor", "needs_follow_up"), (15, "authentication bypass", "no_issue_found"),
          (14, "idor", "reported"), (7, "authentication_bypass", "needs_follow_up"),
          (6, "information_disclosure", "needs_follow_up")],
    "2": [(25, "idor", "reported")],
}
# First and last worker events to API time precision. Counts exclude planner events.
WINDOWS = {
    "1": [(6, 2, "11:00", "13:23", 81), (7, 1, "11:01", "13:10", 90),
          (12, 1, "14:23", "15:07", 56), (14, 1, "15:55", "16:54", 59),
          (15, 2, "15:55", "16:28", 44)],
    "2": [(23, 2, "29:36", "30:30", 63), (25, 2, "31:14", "32:02", 42)],
}


class Orders:
    def __init__(self, tid):
        self.tid = tid
        entries, gaps = [], []
        for i, (intent, label, status) in enumerate(ROWS[tid], 1):
            key = dict(surface=f"https://example.test/{i}?token={PRIVATE}", risk_area=label)
            follow_up = status == "needs_follow_up"
            entries.append(dict(key, outcome=status, intent_id=intent, evidence="Bearer " + PRIVATE,
                                reason=PRIVATE if follow_up else ""))
            if follow_up:
                gaps.append(dict(key, kind=status))
        self.ledger = dict(enabled=True, entries=entries, gaps=gaps, unexamined=[],
                           completeness=dict(state="complete", complete=True, caveat=PRIVATE))
        self.calls = [dict(task_id=n, agent_key="worker", session_id=PRIVATE) for n in (1, 2, 1, 1)]
        self.security = []
        self.facts = {"items": [], "total": 0}
        self.activity = []
        for intent, worker, start, end, count in WINDOWS[tid]:
            for stamp in [start] * (count - 1) + [end]:
                self.activity.append(dict(seq=len(self.activity) + 1, intent_id=str(intent),
                                          worker=f"work#{worker}", ts=f"2026-12-28T19:{stamp}Z", summary=PRIVATE))

    def request(self, method, path):
        if method != "GET":
            raise AssertionError(method)
        if path == f"/api/tasks/{self.tid}/coverage":
            if isinstance(self.ledger, Exception):
                raise self.ledger
            return self.ledger
        if path == "/api/skills/api-recon/usage?limit=200":
            return {"calls": self.calls}
        if path == "/api/skills/api-security/usage?limit=200":
            return {"calls": self.security}
        if path == f"/api/exploration/nodes?task={self.tid}&kind=fact&state=confirmed&q=blocked&page=1&size=200":
            return self.facts
        if path == f"/api/exploration/nodes?task={self.tid}&kind=fact,intent&page=1&size=200":
            return {"items": [], "total": 0, "page": 1, "size": 200, "edges": []}
        prefix = f"/api/exploration/activity?task={self.tid}&since="
        if path.startswith(prefix) and path.endswith("&limit=500"):
            since = int(path[len(prefix):].split("&")[0])
            rows = self.activity[since:since + 500]
            return {"items": rows, "cursor": since + len(rows)}
        raise AssertionError(path)


class ArtexEvidence(unittest.TestCase):
    def publish(self, tid):
        with tempfile.TemporaryDirectory() as directory:
            blind = tid == "1"
            data = dict(mode="discover" if blind else "verify", engine="both" if blind else "artex",
                        workspace=directory, run=RUNS[tid], scope={"sha256": digest("orders")})
            engines = ["artex", "antifox"] if blind else ["artex"]
            receipts = []
            for engine in engines:
                receipt = new_receipt(data, engine, locks(), "fixture")
                receipt.update(task_id=tid, observation_count=1, status="completed", cleanup="complete")
                if engine == "artex":
                    receipt.update(collect_artex_evidence(Orders(tid), tid))
                checked_publication(receipt, "live-engine.schema.json", "receipt")
                receipts.append(receipt)
            rid = "RP-" + "0" * 16
            observations = [dict(id=name, severity="medium") for name in engines]
            result = dict(outcome="reproduced", replays=[rid], observations=engines)
            result.update({"id": "peer"} if blind else {"cases": ["peer"]})
            reviews = [dict(observation_id=name, cases=["peer"], outcome="reproduced", replays=[rid]) for name in engines]
            records = dict(receipts=receipts, observations=observations, reviews=reviews,
                           replays={rid: {"script": "helpers/check.py", "exit_code": 0, "result": result}})
            coverage = None
            if blind:
                coverage = dict(scenarios=[{"id": "peer"}, {"id": "control"}], incomplete=False,
                                demonstrated=dict(blind=1, guided=0),
                                counts=dict(demonstrated=1, tested_without_reproduction=1))
            lines = stage_sidecars(Path(directory), data, records, [result], str, coverage=coverage)
            for path in Path(directory).glob("*.json"):
                self.assertNotIn(PRIVATE, path.read_text())
            self.assertNotIn(PRIVATE, "\n".join(lines))
            return json.loads((Path(directory) / "metrics.json").read_text()), "\n".join(lines)

    def test_blind_joint_report_two_scenarios_one_effect_three_follow_ups(self):
        metrics, report = self.publish("1")
        self.assertEqual(metrics["scenario_coverage"]["assessed"], 2)
        self.assertEqual((metrics["accepted_findings"], metrics["duplicate_observations"]), (1, 1))
        self.assertEqual(metrics["outcome_counts"]["reproduced"], 1)
        artex = metrics["native_coverage"]["artex"]
        self.assertEqual(artex["diagnostics"]["needs_follow_up"], 3)
        task, = artex["tasks"]
        self.assertEqual(len(task["gaps"]), 3)
        entries = task["ledger"]["entries"]
        self.assertEqual(len({entry["surface_sha256"] for entry in entries}), 5)
        self.assertEqual({e["risk_area"] for e in entries if e["risk_class"] == "authentication_bypass"},
                         {"authentication_bypass", "authentication bypass"})
        self.assertTrue(all(e["evidence_sha256"] for e in entries))
        self.assertEqual(task["skills"]["api-recon"]["worker"], 3)
        self.assertEqual(task["skills"]["api-security"]["worker"], 0)
        self.assertEqual(task["activity"]["peak_overlapping_workers"], 2)
        self.assertEqual(sum(w["events"] for w in task["activity"]["windows"]), 330)
        for text in ("2 of 2 declared scenarios assessed", "Independently reproduced effects · 1",
                     "3 open items", "3 follow-up entries", "api-recon 3", "api-security 0"):
            self.assertIn(text, report)

    def test_directed_one_effect_no_recorded_follow_up(self):
        metrics, report = self.publish("2")
        self.assertEqual(metrics["accepted_findings"], 1)
        artex = metrics["native_coverage"]["artex"]
        self.assertEqual(artex["diagnostics"]["needs_follow_up"], 0)
        task, = artex["tasks"]
        self.assertEqual(task["gaps"], [])
        self.assertEqual(task["skills"]["api-recon"]["worker"], 1)
        self.assertEqual(task["activity"]["peak_overlapping_workers"], 1)
        self.assertIn("0 open items", report)

    def test_partial_run_keeps_its_status_and_follow_ups(self):
        source = Orders("1")
        source.ledger["completeness"] = dict(complete=False, state="paused")
        receipt = dict(engine="artex", task_id="1", status="cancelled", observation_count=1,
                       **collect_artex_evidence(source, "1"))
        review = reporting(dict(mode="discover"), dict(receipts=[receipt], observations=[], reviews=[]), [])
        text = "\n".join(report_lines(review, str))
        self.assertIn("supervisor status cancelled", text)
        self.assertIn("Native run state `paused`", text)
        self.assertIn("3 follow-up entries", text)

    def test_unknown_does_not_clear_a_recorded_gap_or_imply_zero(self):
        client = Orders("1")
        receipt = dict(engine="artex", task_id="1", observation_count=1, **collect_artex_evidence(client, "1"))
        for bad in (None, {}, {"enabled": False}, APIError(PRIVATE), dict(client.ledger, task_id=2),
                    dict(client.ledger, gaps=[]), dict(client.ledger, gaps=None),
                    dict(client.ledger, entries=[dict(client.ledger["entries"][0], task_id=2)])):
            source = Orders("1")
            source.ledger = bad
            partial = collect_artex_evidence(source, "1")
            self.assertNotIn("native_coverage", partial)
            self.assertNotIn("artex_ledger", partial)
        for other in (dict(receipt, task_id="2"), dict(engine="artex", task_id="2", observation_count=0)):
            bundle = dict(observations=[], reviews=[], receipts=[receipt, other])
            review = reporting(dict(mode="discover"), bundle, [])
            artex = review["native_coverage"]["artex"]
            self.assertIsNone(artex["diagnostics"])
            self.assertIsNone(artex["tasks"][1]["gaps"])
            self.assertIsNone(artex["tasks"][1]["skills"])
            report = "\n".join(report_lines(review, str))
            self.assertIn("3 open items", report)
            self.assertIn("open items unknown", report)
            self.assertNotIn("0 open items", report)
        client.ledger = TaskMismatch("ownership changed")
        with self.assertRaises(TaskMismatch):
            collect_artex_evidence(client, "1")

    def test_missing_evidence_and_unexamined_class_survive_without_private_labels(self):
        client = Orders("2")
        client.ledger["entries"][0].update(outcome="no_issue_found", evidence="")
        client.ledger.update(unexamined=[PRIVATE], completeness=dict(state="timeout", complete=False),
                             gaps=[dict(kind="unrecorded_risk_class", risk_area=PRIVATE),
                                   dict(kind="missing_evidence", risk_area="idor",
                                        surface=client.ledger["entries"][0]["surface"])])
        evidence = collect_artex_evidence(client, "2")
        self.assertEqual(evidence["artex_ledger"]["state"], "timeout")
        self.assertEqual(evidence["native_coverage"]["unrecorded_risk_class"], 1)
        self.assertEqual(evidence["native_coverage"]["other"], 1)
        self.assertNotIn(PRIVATE, json.dumps(evidence))

    def test_optional_reads_cannot_discard_findings_or_override_ownership(self):
        source = Mock()
        source.tasks.return_value = [{"name": "vulnops-" + RUNS["1"] + "-artex", "id": "1"}]
        source.collect.return_value = [{"task_id": "1", "engine": "artex"}]
        receipt = dict(engine="artex", task_id="1", run=RUNS["1"],
                       **collect_artex_evidence(Orders("1"), "1"))
        self.assertIn("artex_ledger", receipt)
        source.request.side_effect = [TimeoutError(PRIVATE), {}, None, APIError(PRIVATE), {"items": []}, APIError(PRIVATE)]
        self.assertEqual(collect_owned(source, receipt), source.collect.return_value)
        self.assertNotIn("artex_ledger", receipt)
        self.assertNotIn("artex_work", receipt)
        self.assertIsNone(receipt["artex_skills"]["api-recon"])
        self.assertNotIn(PRIVATE, json.dumps(receipt))
        source.request.side_effect = TaskMismatch("ownership changed")
        with self.assertRaises(TaskMismatch):
            collect_owned(source, receipt)

    def test_history_limits_scope_and_activity_pagination(self):
        client = Orders("1")
        client.calls = [dict(task_id=2, agent_key="worker")] * 200
        client.security = [dict(task_id=1, agent_key=key) for key in ["worker", "planner"]]
        client.activity.extend([dict(worker="planner", seq=i) for i in range(331, 502)])
        result = collect_artex_evidence(client, "1")
        self.assertEqual(result["artex_skills"]["api-security"], dict(worker=1, other=1, window_full=False))
        self.assertTrue(result["artex_skills"]["api-recon"]["window_full"])
        self.assertEqual(len(result["artex_activity"]["windows"]), 5)
        receipt = dict(engine="artex", task_id="1", observation_count=1, **result)
        review = reporting(dict(mode="discover"), dict(receipts=[receipt], observations=[], reviews=[]), [])
        self.assertIn("api-recon unknown (limited history)", "\n".join(report_lines(review, str)))
        client.activity[-1].update(inherited=True, source_task_id="2")
        client.security[0]["task_id"] = True
        result = collect_artex_evidence(client, "1")
        self.assertNotIn("artex_activity", result)
        self.assertIsNone(result["artex_skills"]["api-security"])

    def test_worker_prerequisite_is_a_private_fact_reference_only(self):
        source = Orders("1")
        payload = dict(outcome="blocked", summary="[blocked-prerequisite:account] " + PRIVATE,
                       evidence=PRIVATE, revisit_condition=PRIVATE)
        node = dict(type="fact", id="31", origin="work#2", state="confirmed", payload=json.dumps(payload))
        source.facts = {"total": 3, "items": [
            node, dict(node, id="32", origin="planner"),
            dict(node, id="33", payload=json.dumps(dict(payload, outcome="negative")))]}
        receipt = new_receipt(dict(run=RUNS["1"], scope={"sha256": digest("orders")}), "artex", locks(), "fixture")
        receipt.update(task_id="1", artex_roles=["peer_a", "peer_b"],
                       artex_profile=dict(profile="vulnops-unattended-v1", worker_prompt_version=3,
                                          visible_skills=["api-recon", "api-security"], api_security=True,
                                          worker_prompt_sha256=digest("worker")),
                       **collect_artex_evidence(source, "1"))
        checked_publication(receipt, "live-engine.schema.json", "receipt")
        self.assertEqual(receipt["artex_blockers"]["facts"], [dict(fact_id="31", category="account")])
        review = reporting(dict(mode="discover"), dict(receipts=[receipt], observations=[], reviews=[]), [])
        report = "\n".join(report_lines(review, str))
        self.assertIn("missing prerequisite · account · fact 31", report)
        self.assertIn("visible skills api-recon, api-security", report)
        self.assertIn("api-security 0", report)
        self.assertNotIn(PRIVATE, json.dumps([receipt, report]))
        for invalid in (dict(source.facts, total=201), dict(source.facts, task_id="2"),
                        dict(total=1, items=[dict(node, inherited=True)]),
                        dict(total=1, items=[dict(node, payload=PRIVATE)])):
            source.facts = invalid
            self.assertNotIn("artex_blockers", collect_artex_evidence(source, "1"))
