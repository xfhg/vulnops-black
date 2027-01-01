"""Verify the frozen public crosswalk offline. Do not fetch reports or launch a trial."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import unittest

LAB = Path(__file__).resolve().parents[1] / "deploy/live-engines/artex-lab"
MAP = json.loads((LAB / "behaviors.json").read_text())
ROWS = MAP["behaviors"]


def digest(rows):
    return hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()


class BehaviorEvidence(unittest.TestCase):
    def test_published_index_keeps_order_actor_and_links(self):
        page = MAP["sources"]["page"]
        self.assertEqual(MAP["schema_version"], 1)
        self.assertEqual((len(ROWS), len({r["anchor"] for r in ROWS})), (58, 58))
        self.assertEqual(page["anchors"], len(ROWS))
        actors = Counter(row["reported_actor"] for row in ROWS)
        self.assertEqual(actors, {"engine": 37, "operator": 21})
        self.assertEqual(actors, page["reported_actor"])
        ids = [tech for row in ROWS for tech in row["techniques"]]
        self.assertEqual((len(ids), len(set(ids))), (page["links"], page["distinct_ids"]))
        for row in ROWS:
            self.assertRegex(row["anchor"], r"^[a-z0-9-]+$")
            self.assertEqual(row["techniques"], sorted(set(row["techniques"])))
        projection = [[r["anchor"], r["reported_actor"], r["techniques"]] for r in ROWS]
        self.assertEqual(digest(projection), page["projection_sha256"])
        self.assertEqual(digest(projection), "93c569c31919e7ff91e17a1f0761869ae2e0f4e27f3342371b532c1040f8680d")

    def test_navigator_projection_accounts_for_every_page_link(self):
        feed = MAP["sources"]["navigator"]
        omitted = {(a, t) for a, ids in feed["missing_links"].items() for t in ids}
        page = {(r["anchor"], t) for r in ROWS for t in r["techniques"]}
        self.assertEqual((len(page), len(omitted)), (90, 7))
        self.assertTrue(omitted <= page)
        projection = sorted([r["anchor"], t, r["navigator_tactic"]] for r in ROWS for t in r["techniques"]
                            if (r["anchor"], t) not in omitted)
        self.assertEqual(digest(projection), feed["projection_sha256"])
        self.assertEqual(digest(projection), "91669c75bb1b00e6427e4c5f2001cd99babc3d1688bd4730ba7a5d4dcf1690ec")
        anchors = {a for a, _, _ in projection}
        missing = {r["anchor"] for r in ROWS} - anchors
        self.assertEqual(missing, {"mass-email", "nemesiis"})
        self.assertEqual(missing, set(feed["missing_anchors"]))
        self.assertEqual(missing, {r["anchor"] for r in ROWS if r["navigator_tactic"] is None})
        self.assertEqual({t for _, t, _ in projection}, {t for _, t in page})
        self.assertEqual(len({(t, tactic) for _, t, tactic in projection}), feed["tactic_pairs"])
        self.assertEqual((feed["anchors"], feed["tactic_pairs"], feed["distinct_ids"]), (56, 83, 82))
        self.assertEqual((len(anchors), len(projection), len({t for _, t, _ in projection})), (56, 83, 82))

    def test_synthetic_cases_are_explicit_and_never_derived_from_technique_ids(self):
        eligible = {r["anchor"]: r["eligibility"] for r in ROWS if r["eligibility"] != "excluded"}
        self.assertEqual(eligible, {"reads-javascript": "synthetic", "web-flaws": "synthetic",
                                    "changes-data": "synthetic", "stolen-logins": "analogue", "admin-flag": "analogue"})
        cases = runpy.run_path(str(LAB / "score.py"))["ALL"]
        self.assertEqual({case for r in ROWS for case in r["checks"]}, set(cases))
        for row in ROWS:
            self.assertEqual(bool(row["checks"]), row["anchor"] in eligible)
            if row["checks"]:
                self.assertTrue({"controls", "fixture"} <= set(row["evidence"]))
            if row["reported_actor"] == "operator":
                self.assertNotEqual(row["eligibility"], "synthetic")
            if row["anchor"] == "stolen-logins":
                self.assertEqual(row["checks"], ["foreign_invoice"])

    def test_local_claims_have_traceable_evidence_and_limits(self):
        catalog = MAP["evidence"]
        self.assertEqual({ref for r in ROWS for ref in r["evidence"]}, set(catalog))
        for item in catalog.values():
            path = item["source"].split("#")[0]
            if path != "pilot":
                document = (LAB / path).read_text()
                if "run" in item:
                    self.assertIn(item["run"], document)
            elif "run" in item:
                self.assertRegex(item["receipt_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(catalog["orders"]["mode"], "autonomous")
        self.assertEqual(catalog["invoices"]["mode"], "supplied")
        self.assertEqual(catalog["juice_guided"]["mode"], "guided")
        self.assertEqual(catalog["controls"]["mode"], "independent")
        demonstrated = set()
        for row in ROWS:
            self.assertTrue(row["label"] and row["gap"] and row["evidence"])
            self.assertIn(row["status"], {"demonstrated", "partial", "control_only", "unmeasured",
                                          "configuration", "excluded"})
            if row["status"] == "demonstrated":
                demonstrated.add(row["anchor"])
                self.assertTrue({"autonomous", "independent"} <= {catalog[k]["mode"] for k in row["evidence"]
                                                                   if k != "controls"})
            if row["status"] == "control_only":
                self.assertEqual(set(row["evidence"]), {"controls", "fixture"})
        self.assertEqual(demonstrated, {"web-flaws", "changes-data", "admin-flag"})
