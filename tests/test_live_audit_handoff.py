"""Audit-to-engine handoff without engine-specific prompts or target knowledge."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_live_verification import dossier_hash, live, put
from live_api import AntiFox, Artex
from live_contract import locks
import live_strix


class AuditHandoff(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        repo = self.root / "target/spectrometer"
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=fixture", "-c", "user.email=test@localhost",
                        "commit", "-qm", "test", "--allow-empty"], check=True)
        self.target = self.root / "context/target.json"
        put(self.target, {"endpoints": [{"url": "https://192.0.2.27:8443/observatory", "repo": "spectrometer"}]})
        runs = self.root / "scans/spectrometer/runs"
        self.audit, self.adv = runs / "record-A", runs / "record-B"
        self.original = {"id": "F-711", "verdict": "confirmed", "title": "Missing authorization: calibration without ownership",
                         "severity": "high", "risk_score": 8, "attacker": {"starting_access": "technician"},
                         "conditions": ["shared instrument"], "impact": "x" * 14000 + " calibration drift",
                         "trace": [{"file": "channels.rs", "line": 73}], "source_refs": [
                             {"kind": "sast", "source_id": "linked", "artifact_ref": "sast/results.json"}],
                         "technical_examples": [{"content": "synthetic example"}], "secret": "not for export"}
        self.followup = {"id": "AF-711", "title": "Cross-instrument export", "verdict": "confirmed",
                         "attack_summary": "An export returns another dataset.",
                         "exploitation": {"setup": ["technician"], "steps": [{"action": "export", "token": "private-value"}]},
                         "impact_limits": ["No raw measurements retained.", "header Cookie: sid=opaque-header",
                                           "https://test:opaque-userinfo@internal.invalid/"]}
        self.publish(self.audit, [self.original])
        self.publish(self.adv, [self.followup], reviews=[], links=[{"finding_id": "AF-711", "baseline_ids": ["F-711"]}])
        put(self.audit / live.SAST, [{"id": "linked", "title": "already promoted", "verification_level": "environment_required",
                                      "validation": {"candidate_id": "linked", "status": "source_verified"}}])

    def publish(self, base, findings, **extra):
        put(base / live.FINAL, {"run_id": base.name, "findings": findings, **extra})
        put(base / "report/security-report.json", {"run_id": base.name, "summary": {}, "findings": findings})
        (base / "report/security-report.md").write_text("Report")
        manifest = {"repository": "spectrometer", "status": "complete", "run_id": base.name}
        if base == self.adv:
            manifest.update(mode="deep", source_run_id=self.audit.name)
        put(base / ("advantage-manifest.json" if base == self.adv else "run-manifest.json"), manifest)

    def prepare(self, engine, *, from_audit=True, case_id=None):
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            run = live.prepare(self.root, engine=engine, from_audit=from_audit, case_id=case_id)
        return json.loads(Path(run["input"]).read_text())

    def test_native_assignments_are_identical_and_contain_only_reviewed_facts(self):
        goals = []
        for engine, client in [("antifox", AntiFox), ("artex", Artex)]:
            data = self.prepare(engine)
            body = client("http://fixture.invalid", "test").create_body(data, 7)
            self.assertNotIn("timeout_seconds", body)
            goals.append(body["goal"])
        data = self.prepare("strix")
        work = self.root / "controller"
        work.mkdir()
        sx = live_strix.Strix(SimpleNamespace(state=self.root, pins=locks(), verify_network=lambda: {}))
        sx.hosts = "127.0.0.1 localhost"
        sx.gateway = {"LIVE_LLM_MODEL": "fake", "LIVE_LLM_API_KEY": "private-value", "LIVE_LLM_BASE_URL": "http://local"}
        with patch.object(tempfile, "mkdtemp", return_value=str(work)), patch.object(os, "chown"), \
                patch.object(live_strix, "extract"), patch.object(live_strix, "endpoint"), patch.object(subprocess, "Popen"):
            sx.create(data, None)
        goals.append((work / "instructions").read_text())
        self.assertEqual(len(set(goals)), 1)
        assignment = json.loads(goals[0])
        self.assertEqual(set(assignment), {"objective", "scope", "endpoints", "cases"})
        self.assertEqual(assignment["endpoints"], data["endpoints"])
        self.assertEqual(assignment["scope"], data["scope"])
        first, second = assignment["cases"]
        self.assertEqual((first["id"], second["id"]), ("audit:F-711", "advantage:AF-711"))
        self.assertEqual((first["source_run_id"], second["source_run_id"]), (self.audit.name, self.adv.name))
        for key in ("title", "severity", "risk_score", "attacker", "conditions", "trace", "impact", "source_refs"):
            self.assertEqual(first[key], self.original[key])
        self.assertEqual(second["baseline_ids"], ["F-711"])
        self.assertEqual(second["attack_summary"], self.followup["attack_summary"])
        self.assertNotIn("exploitation", second)
        self.assertEqual(first["source_status"], "confirmed")
        self.assertNotIn("missing_proof", first)
        for token in ("synthetic example", "not for export", "private-value", "opaque-", str(self.root),
                      "Revisit gaps", "worker directory", "browser", "python3"):
            self.assertNotIn(token, goals[0])

    def test_native_seed_is_the_authorized_route_and_all_reviewed_cases_are_preserved(self):
        target = json.loads(self.target.read_text())
        route = target["endpoints"][0]
        route["context"] = "Source documentation at https://docs.invalid"
        put(self.target, target)
        roots = [{"file": "sensor.rs", "line": 8, "mechanism": "No owner check"}]
        findings = [dict(self.original, id=f"F-{n}", attack_summary=f"Cross-owner read {n}",
                         conditions=["Local reproduction used http://fixture.invalid"],
                         root_causes=roots, affected_components=[{"entrypoints": ["read", "read"]}],
                         transitions=[{"proof": "internal graph " * 1200}]) for n in range(1, 81)]
        self.publish(self.audit, findings)
        data = self.prepare("antifox")
        for client in (AntiFox, Artex):
            goal = client("http://fixture.invalid", "test").create_body(data, 7)["goal"]
            self.assertLess(goal.index(route["url"]), goal.index("https://docs.invalid"))
            self.assertLess(goal.index(route["url"]), goal.index("http://fixture.invalid"))
            cases = json.loads(goal)["cases"]
            self.assertEqual([x["id"] for x in cases], [x["id"] for x in data["cases"]])
            self.assertEqual(cases[79]["attack_summary"], "Cross-owner read 80")
            self.assertEqual(cases[79]["root_causes"], roots)
            self.assertEqual(cases[79]["entrypoints"], ["read"])
            self.assertEqual(cases[79]["conditions"], findings[-1]["conditions"])
            self.assertNotIn("internal graph", goal)
            self.assertEqual(data["cases"][79]["transitions"], findings[-1]["transitions"])

    def test_full_report_is_explicit_and_never_relaxes_case_selection(self):
        for engine in ("direct", "artex", "antifox", "strix", "both"):
            self.assertEqual(self.prepare(engine, from_audit=False)["cases"], [])
        direct = self.prepare("direct")
        for engine in ("artex", "antifox", "strix", "both"):
            sample = self.prepare(engine)
            for key in ("scope", "endpoints", "cases", "sources"):
                self.assertEqual(direct[key], sample[key])
        self.assertEqual(direct["engine"], "direct")
        self.assertTrue(direct["case_reconciliation"])
        only, = self.prepare("both", case_id="advantage:AF-711")["cases"]
        self.assertEqual(only["id"], "advantage:AF-711")
        self.publish(self.audit, [], rejections=[self.original])
        self.publish(self.adv, [], reviews=[{"status": "rejected"}])
        put(self.audit / live.SAST, [])
        put(self.target, {"endpoints": [{"url": "https://unreachable.invalid/", "service": "analyzer"}]})
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            data = self.prepare("antifox")
        self.assertEqual(data["cases"], [])
        self.assertTrue((Path(data["output"]) / "report.md").is_file())

    def test_foreign_publications_are_rejected_before_projecting_any_evidence(self):
        for kind, path in (("audit", self.audit / "run-manifest.json"),
                           ("advantage", self.adv / "advantage-manifest.json")):
            with self.subTest(kind=kind), patch.object(live, "report_case", side_effect=AssertionError):
                manifest = json.loads(path.read_text())
                put(path, dict(manifest, repository="unrelated-service"))
                with self.assertRaisesRegex(ValueError, f"{kind} repository differs"):
                    self.prepare("artex")
                put(path, manifest)

    def test_default_and_explicit_selection_retain_the_same_corrected_evidence(self):
        ref = "final-verification/results/F-711.json"
        row = dict(self.original, verdict="needs_environment", independent_verification_ref=ref)
        self.publish(self.audit, [row])
        review = {"finding_id": row["id"], "status": "needs_environment",
                  "dossier_review": {"dossier_sha256": dossier_hash(row)},
                  "objective_results": [{"status": "pending"}], "model": "do not send"}
        put(self.audit / ref, review)
        default = self.prepare("direct", from_audit=False)
        selected = self.prepare("both", case_id="audit:F-711")
        self.assertEqual(default["cases"], selected["cases"])
        self.assertEqual(default["reviewed_evidence"], selected["reviewed_evidence"])
        evidence = default["reviewed_evidence"]["audit:F-711"]
        self.assertIn("transition_results", evidence["unavailable"])
        self.assertEqual(evidence["review"]["objective_results"], review["objective_results"])
        self.assertNotIn("model", evidence["review"])
        related = self.prepare("both", case_id="advantage:AF-711")
        self.assertEqual(len(related["cases"]), 1)
        self.assertEqual(related["reviewed_evidence"]["advantage:AF-711"]["dependencies"]["F-711"]["attacker"],
                         row["attacker"])
        put(self.audit / ref, dict(review, finding_id="F-007"))
        with self.assertRaisesRegex(ValueError, "selected finding"):
            self.prepare("direct", from_audit=False)

    def test_dependency_and_review_references_survive_without_producer_details(self):
        dependency = {"advisory_id": "ADV-81", "package": "spectral-decoder", "installed_version": "3.1",
                      "affected_use": "Sample import", "reachability": "reachable"}
        verification = {"level": "source_verified", "source_validation_refs": ["sast/results.json#linked"]}
        ref = {"execution_id": self.audit.name, "artifact_ref": "sast/results.json"}
        linked = {"level": "dynamic_verified", "source_validation_refs": [ref],
                  "reproduction_ref": {"execution_id": self.adv.name, "artifact_ref": "proof/record.json"}}
        self.publish(self.audit, [dict(self.original, finding_kind="dependency",
                                      dependency=dict(dependency, internal="omit"),
                                      verification=dict(verification, actor="omit", reproduction_ref=None))])
        self.publish(self.adv, [dict(self.followup, finding_kind="code", dependency=None,
                                    verification=dict(linked, model="omit"))])
        first, second = self.prepare("antifox")["cases"]
        self.assertEqual(first["finding_kind"], "dependency")
        self.assertEqual(first["dependency"], dependency)
        self.assertEqual(first["verification"], verification)
        self.assertEqual(second["finding_kind"], "code")
        self.assertNotIn("dependency", second)
        self.assertEqual(second["verification"], linked)

    def test_unresolved_advantage_reviews_override_synthesis_and_bind_the_actual_dossier(self):
        proposed = {"id": "AF-19", "title": "Archive read", "status": "verified", "impact": "Peer access"}
        put(self.adv / "synthesis/findings.json", {"findings": [proposed]})
        ref = "final-verification/results/AF-19.json"
        review = {"finding_id": proposed["id"], "status": "needs_environment", "closure_reason": "No shared receiver",
                  "dossier_review": {"dossier_sha256": dossier_hash(proposed)}}
        put(self.adv / ref, review)
        receipt = {"artifact_ref": ref, "finding_id": proposed["id"], "status": review["status"],
                   "sha256": hashlib.sha256((self.adv / ref).read_bytes()).hexdigest()}
        self.publish(self.adv, [self.followup], reviews=[receipt])
        pending = self.prepare("artex")["cases"][-1]
        self.assertEqual(pending["source_status"], "needs_environment")
        self.assertEqual(pending["missing_proof"], review["closure_reason"])
        self.assertEqual(pending["impact"], proposed["impact"])
        put(self.adv / ref, dict(review, closure_reason="Changed"))
        with self.assertRaisesRegex(ValueError, "published Advantage review"):
            self.prepare("artex")


if __name__ == "__main__":
    unittest.main()
