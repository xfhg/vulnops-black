"""Exercise the discovery handoff using real archived receipts and an offline runner."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_bundle import load_records
from live_contract import atomic_json, compile_scope, locks
from live_coverage import begin_guided, coverage_ledger, coverage_summary
from live_replay import replay
from live_supervisor import new_receipt, now, save_record


class Coverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.work = root / "work" / "probes"
        (self.work / "helpers/guided").mkdir(parents=True)
        self.host = SimpleNamespace(state=root / "private")
        self.url = "https://192.0.2.1/orders"
        scope = compile_scope({"application": "lab", "targets": [
            {"host": "192.0.2.1", "protocol": "tcp", "ports": [443]}]})
        self.data = {"run": "run1", "mode": "discover", "engine": "artex", "scope": scope,
                     "harness_root": str(root), "workspace": str(self.work), "live_config": {"timeout_seconds": 0}}
        receipt = new_receipt(self.data, "artex", locks(), "fixture")
        receipt.update(status="completed", cleanup="complete", finished_at=now())
        save_record(self.host.state / "runs/run1/artex", receipt, [])
        self.row = {"id": "peer", "method": "http", "source": "orders menu", "expected": "peer read", "url": self.url}
        atomic_json(self.work / "results.json", [])

    def ledger(self, rows=None, results=None):
        if rows is not None:
            atomic_json(self.work / "coverage.json", rows)
        return coverage_ledger(self.data, results or [], load_records(self.data, self.host.state), self.host.state)

    def record(self, name, proof, key, *, guided=False, scenario=None, measured=None):
        def runner(data, host, argv, **kwargs):
            rid = data["_replay_id"]
            url, = proof["response_urls"]
            evidence = json.loads(proof["observation"]) if guided else {}
            event = dict(run=data["run"], assignment=data["run"], replay=rid, cases=[key], url=url,
                         session="visit", control_session="owner", fresh_session=True,
                         identity=dict(session="visit", authority="peer", url=url),
                         actor="client", authority="peer", event="requests order", state="private order",
                         measurements=[dict(case=key, requirement="expected", value="peer read")],
                         method=evidence.get("method", "http"), control="owner read",
                         observed="peer comparison", state_changes=[])
            event["outcome"] = measured or proof["outcome"]
            if scenario:
                event["scenario"] = {"id": scenario, "expected": "peer read"}
            if "browser_marker" in evidence:
                event.update(browser_marker=evidence["browser_marker"])
            if event["outcome"] == "contradicted":
                event.update(effective_control=True)
            path = host.state / "runs" / data["run"] / "witness" / (rid + ".json")
            atomic_json(path, event)
            path.chmod(0o600)
            return 0, json.dumps(proof).encode()
        return replay(self.data, self.host, name, runner=runner)["id"]

    def run_probe(self, row, outcome="reproduced", *, measured=None, **extra):
        name = "helpers/guided/" + row["id"] + ".py"
        (self.work / name).write_text("# offline fixture\n")
        begin_guided(self.data, self.host.state, name)
        evidence = {"method": row["method"], "fresh_session": True, "control": "owner read",
                    "observed": "peer comparison", "session": "visit", **extra}
        result = {"outcome": outcome, "response_urls": [self.url], "observation": json.dumps(evidence)}
        return self.record(name, result, row["id"], guided=True, measured=measured)

    def test_incomplete_and_all_nondecisive_statuses(self):
        self.assertIn("incomplete", coverage_summary(self.ledger()))
        rows = [self.row, dict(self.row, id="mail", status="blocked", reason="No mailbox"),
                dict(self.row, id="other", status="excluded", reason="Outside scope", url="https://192.0.2.2/")]
        ledger = self.ledger(rows)
        self.assertTrue(ledger["incomplete"])
        self.assertEqual([r["status"] for r in ledger["scenarios"]], ["untested", "blocked", "excluded"])
        for invalid in ([self.row, self.row], [dict(self.row, url="https://192.0.2.2/")],
                        [dict(self.row, reason="password=private")], [dict(self.row, status="demonstrated")]):
            with self.assertRaises(ValueError):
                self.ledger(invalid)

    def test_guided_binding_positive_negative_and_freeze(self):
        rows = [self.row, dict(self.row, id="render", method="browser")]
        self.ledger(rows)
        self.row.update(status="tested_without_reproduction", replay=self.run_probe(self.row, "contradicted"))
        rows[1].update(status="demonstrated", replay=self.run_probe(rows[1], browser_marker=True))
        ledger = self.ledger(rows)
        self.assertEqual(ledger["demonstrated"], {"blind": 0, "guided": 1})
        self.assertEqual(ledger["counts"]["tested_without_reproduction"], 1)
        self.assertFalse(ledger["incomplete"])
        with self.assertRaisesRegex(ValueError, "frozen"):
            self.ledger(rows, [{"id": "LF-1"}])
        with self.assertRaisesRegex(ValueError, "frozen"):
            self.ledger(rows[:1])
        with self.assertRaises(ValueError):
            self.ledger([self.row, dict(rows[1], replay=self.row["replay"])])
        with self.assertRaises(ValueError):
            self.ledger([dict(self.row, status="demonstrated"), rows[1]])
        (self.work / "helpers/guided/peer.py").write_text("# replaced\n")
        with self.assertRaisesRegex(ValueError, "executed bytes"):
            self.ledger(rows)

    def test_guided_denial_cannot_be_promoted_by_a_helper(self):
        self.ledger([self.row])
        rid = self.run_probe(self.row, "reproduced", measured="contradicted")
        with self.assertRaisesRegex(ValueError, "independent"):
            self.ledger([dict(self.row, replay=rid, status="demonstrated")])

    def test_conflicting_witness_cannot_be_dropped_or_promoted(self):
        from live_risk import replay_conflicts, reporting, report_lines
        self.ledger([self.row])
        first = self.run_probe(self.row)
        other = self.run_probe(self.row, "contradicted")
        for rid, status in ((first, "demonstrated"), (other, "tested_without_reproduction")):
            with self.assertRaisesRegex(ValueError, "conflicting independent"):
                self.ledger([dict(self.row, replay=rid, status=status)])
        bundle = load_records(self.data, self.host.state)
        review = reporting(self.data, bundle, [])
        self.assertEqual(review["replay_conflicts"], [sorted([first, other])])
        self.assertIn("Conflicting independent", "\n".join(report_lines(review, str)))
        # A fresh session is expected. A changed initial state, role or service
        # is a separate control, even on the same scenario.
        event = bundle["replays"][other]["witness"]
        event["session"] = event["identity"]["session"] = "new-visit"
        self.assertTrue(replay_conflicts(bundle["replays"]))
        for key in ("actor", "authority", "state", "method", "url", "event", "control", "assignment"):
            before = event[key]
            event[key] = "changed"
            self.assertFalse(replay_conflicts(bundle["replays"]))
            event[key] = before
        bundle["replays"][other]["exit_code"] = 1
        self.assertFalse(replay_conflicts(bundle["replays"]))

    def test_browser_and_session_evidence(self):
        row = dict(self.row, method="browser")
        self.ledger([row])
        for evidence in ({}, {"browser_marker": False}, {"browser_marker": True, "fresh_session": False}):
            rid = self.run_probe(row, **evidence)
            with self.assertRaises(ValueError):
                self.ledger([dict(row, replay=rid, status="demonstrated")])

    def test_blind_credit_requires_a_matching_result_and_receipt(self):
        helper = "helpers/blind.py"
        (self.work / helper).write_text("# original blind helper\n")
        proof = {"outcome": "reproduced", "response_urls": [self.url], "observation": "peer read"}
        rid = self.record(helper, proof, "LF-1", scenario=self.row["id"])
        finding = dict(proof, id="LF-1", scripts=[helper], replays=[rid])
        row = dict(self.row, status="demonstrated", finding="LF-1", replay=rid)
        ledger = self.ledger([row], [finding])
        self.assertEqual(ledger["demonstrated"], {"blind": 1, "guided": 0})
        for invalid in (dict(row, expected="Account takeover"), dict(row, finding="LF-2"), dict(row, method="browser"), dict(row, replay="RP-fake")):
            with self.assertRaises(ValueError):
                self.ledger([invalid], [finding])
        with self.assertRaisesRegex(ValueError, "blind finding credit"):
            self.ledger([row], [dict(finding, scripts=["helpers/guided/peer.py"])])

    def test_one_native_finding_can_cover_two_independently_replayed_operations(self):
        helper = "helpers/blind.py"
        (self.work / helper).write_text("# two related operations\n")
        urls = [self.url, self.url + "/other"]
        rows = []
        for i, url in enumerate(urls):
            proof = {"outcome": "reproduced", "response_urls": [url], "observation": "peer read"}
            rid = self.record(helper, proof, "LF-1", scenario=f"op-{i}")
            rows.append(dict(self.row, id=f"op-{i}", url=url, status="demonstrated", finding="LF-1", replay=rid))
        finding = dict(id="LF-1", outcome="reproduced", response_urls=urls, scripts=[helper],
                       replays=[row["replay"] for row in rows])
        self.assertEqual(self.ledger(rows, [finding])["demonstrated"]["blind"], 2)
        with self.assertRaises(ValueError):
            self.ledger([rows[0], dict(rows[0], id="duplicate")], [finding])

    def test_no_scope_or_case_substitution(self):
        row = dict(self.row, url=self.url + "/other")
        self.ledger([row])
        with self.assertRaises(ValueError):
            begin_guided(self.data, self.host.state, "helpers/guided/unregistered.py")
        rid = self.run_probe(row)
        with self.assertRaisesRegex(ValueError, "independent replay"):
            self.ledger([dict(row, status="demonstrated", replay=rid)])


if __name__ == "__main__":
    unittest.main()
