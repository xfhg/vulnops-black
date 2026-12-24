"""Replay reporting must distinguish missing measurements from negative evidence."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_bundle
from live_risk import reporting, report_lines


class ReplayStatus(unittest.TestCase):
    def test_native_claims_do_not_count_as_replay(self):
        cases = ["pending", "omitted", "blocked", "untested", "legacy"]
        rows = [dict(cases=[key], outcome="unresolved", disposition="inconclusive",
                     observation="Engine response.", next_step="Check with a clean client.") for key in cases]
        rows[0]["replay_status"] = "pending"
        rows[1]["replay_status"] = "not_performed"
        rows[2]["disposition"] = "environment_blocked"
        rows[3]["disposition"] = "untested"
        rows[4] = dict(cases=["legacy"], outcome="unresolved", next_step="A recommendation is not a queued check.")
        records = dict(receipts=[], replays={}, observations=[dict(id="obs", severity="high", engine_confirmed=True)],
                       reviews=[dict(observation_id="obs", cases=cases)])
        with tempfile.TemporaryDirectory() as work:
            data = dict(mode="verify", workspace=work)
            metrics = live_bundle.metrics(data, records, rows)
            self.assertIsNone(metrics["accepted_findings"])
            self.assertIsNone(metrics["failed_reproductions"])
            summary = reporting(data, records, rows)
        self.assertEqual(summary["replay_counts"], {"pending": 1, "unavailable": 1, "not_performed": 3})
        self.assertIsNone(summary["outcome_counts"]["reproduced"])
        self.assertIsNone(summary["outcome_counts"]["contradicted"])
        report = "\n".join(report_lines(summary, str))
        for label in ("Engine-confirmed", "Awaiting independent replay", "Independent verification unavailable", "Not performed"):
            self.assertIn(label, report)
        self.assertNotIn("0 reproduced", report)
        self.assertNotIn("Inconclusive after replay", report)

    def test_only_linked_replays_measure_a_result(self):
        rows = [dict(id="a", observations=["first"], outcome="contradicted", replays=["control"]),
                dict(id="b", observations=["second"], outcome="unresolved", replays=["attempt"]),
                dict(id="c", observations=["third"], outcome="unresolved", replays=[])]
        records = dict(receipts=[], reviews=[], observations=[], replays={
            "control": dict(script="helpers/control.py", exit_code=0, result=dict(outcome="contradicted")),
            "attempt": dict(script="helpers/attempt.py", exit_code=1, result=dict(outcome="unresolved"))})
        with tempfile.TemporaryDirectory() as work:
            data = dict(mode="discover", workspace=work)
            self.assertEqual(live_bundle.metrics(data, records, rows)["accepted_findings"], 0)
            result = reporting(data, records, rows)
        self.assertEqual(result["replay_counts"], {"contradicted": 1, "inconclusive": 1, "not_performed": 1})
        self.assertEqual(result["outcome_counts"]["reproduced"], 0)
        self.assertIn("Independently contradicted", "\n".join(report_lines(result, str)))

    def test_legacy_replay_cannot_be_relabelled_unavailable(self):
        row = dict(cases=["case"], outcome="unresolved", scripts=["check"], response_urls=["url"],
                   replay_status="unavailable")
        records = dict(observations=[], replays={"receipt": dict(script="check", result=row)})
        with self.assertRaisesRegex(ValueError, "recorded independent replay"):
            live_bundle.verify_reviews({}, [row], records)

    def test_grouped_cases_use_the_assigned_replay_even_without_inline_ids(self):
        records = dict(receipts=[], reviews=[], observations=[],
                       case_replays=[dict(cases=["first", "second"], replays=["attempt"])])
        rows = [dict(cases=["first", "second"], outcome="unresolved", disposition="environment_blocked")]
        summary = reporting(dict(mode="verify"), records, rows)
        self.assertEqual(summary["replay_counts"], {"inconclusive": 2})
        self.assertEqual(summary["disposition_counts"], {"environment_blocked": 2})
