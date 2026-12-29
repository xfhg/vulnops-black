"""Exercise endpoint intake, completed publication selection and live red-team reporting."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from dossier_contract import dossier_hash

spec = importlib.util.spec_from_file_location("live_verification", ROOT / "scripts/live-verification.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def bundle(base, kind, findings=(), **extra):
    final = {"run_id": base.name, "findings": list(findings), **extra}
    put(base / live.FINAL, final)
    put(base / "report/security-report.json", {"run_id": base.name, "summary": {}, "findings": list(findings)})
    (base / "report/security-report.md").write_text("Published report")
    manifest = {"repository": "shop", "status": "complete", "run_id": base.name}
    if kind == "advantage":
        manifest.update(mode="deep", source_run_id="20260101-audit")
    put(base / ("advantage-manifest.json" if kind == "advantage" else "run-manifest.json"), manifest)


class LiveVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "target/shop"
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=fixture", "-c", "user.email=test@localhost",
                        "commit", "-qm", "test", "--allow-empty"], check=True)
        self.runs = self.root / "scans/shop/runs"
        self.audit = self.runs / "20260101-audit"
        self.adv = self.runs / "advantage-20260102"
        self.url = "http://127.0.0.1:8080/api"
        self.config = self.root / "context/target.json"
        put(self.config, {"endpoints": [{"url": self.url, "repo": "shop"}]})
        claim = "A peer requests an order belonging to a different owner."
        finding = {"id": "F-001", "title": "Private order", "status": "needs_environment", "severity": "high",
                   "attack_summary": claim}
        bundle(self.audit, "audit", [finding], input_claims=[
            {"input_ref": live.SAST + ":linked", "finding_ids": ["F-001"], "disposition": "eligible"},
            {"input_ref": live.SAST + ":closed", "finding_ids": [], "disposition": "rejected"}])
        rows = [{"id": key, "title": "SAST case", "verification_level": "environment_required", "severity": "medium",
                 "validation": {"candidate_id": key, "status": "environment_required"}}
                for key in ("linked", "closed", "open")]
        put(self.audit / live.SAST, rows)
        review_ref = "final-verification/results/AF-001.json"
        dossier = {"id": "AF-001", "title": "Private order on clone", "severity": "critical", "attack_summary": claim}
        review = {"finding_id": "AF-001", "status": "needs_environment", "closure_reason": "Needs two users.",
                  "dossier_review": {"dossier_sha256": dossier_hash(dossier)}}
        put(self.adv / review_ref, review)
        put(self.adv / "synthesis/findings.json", {"findings": [dossier], "links": [
            {"finding_id": "AF-001", "baseline_ids": ["F-001"], "source_view": "base"}]})
        bundle(self.adv, "advantage", reviews=[{"artifact_ref": review_ref, "finding_id": "AF-001",
            "status": "needs_environment", "sha256": hashlib.sha256((self.adv / review_ref).read_bytes()).hexdigest()}],
            unconfirmed=[{"finding_id": "AF-002", "outcome": "execution_failed"}])

    def prepare(self):
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            return live.prepare(self.root)

    def legacy_direct(self):
        # Pre-investigation direct publications remain readable without synthetic proof.
        run = self.prepare()
        path = Path(run["input"])
        data = json.loads(path.read_text())
        del data["investigation_version"]
        (path.parent / "investigation-origin.json").unlink()
        put(path, data)
        return run

    def test_intake_merges_shared_test_and_preserves_published_bytes(self):
        before = {p: p.read_bytes() for p in self.runs.rglob("*") if p.is_file()}
        run = self.legacy_direct()
        data = json.loads(Path(run["input"]).read_text())
        self.assertEqual([c["id"] for c in data["cases"]], ["audit:F-001", "sast:open", "advantage:AF-001"])
        self.assertEqual(data["cases"][-1]["baseline_ids"], ["F-001"])
        out = Path(run["workspace"])
        script = out / "helpers/check access.py"
        script.parent.mkdir()
        script.write_text("print('control passed')")
        (out / "intermediate.log").write_text("temporary fixture diagnostics")
        checked = {"cases": ["audit:F-001", "advantage:AF-001"], "outcome": "reproduced",
                   "observation": "The other tenant read the private fixture.", "attack_path": "Owner then peer.",
                   "endpoints": [self.url], "response_urls": [self.url + "/orders/fixture"], "scripts": ["helpers/check access.py"]}
        unresolved = {**checked, "cases": ["sast:open"], "endpoints": [], "response_urls": [], "outcome": "unresolved",
                      "observation": "Login is unavailable.", "scripts": []}
        for change in ({"cases": ["missing"]}, {"endpoints": ["https://elsewhere"]}, {"scripts": ["helpers/../results.json"]},
                       {"scripts": ["helpers/missing"]}, {"outcome": "confirmed"}, {"observation": ""},
                       {"observation": "Authorization: Bearer synthetic-fixture-value"}):
            put(out / "results.json", [{**checked, **change}, unresolved])
            with self.assertRaises(ValueError):
                live.finish(self.root, run["run"])
            self.assertFalse(Path(run["output"]).exists())
        for outcome in ("reproduced", "contradicted"):
            old = {k: v for k, v in checked.items() if k != "response_urls"}
            put(out / "results.json", [{**old, "outcome": outcome}, unresolved])
            with self.assertRaisesRegex(ValueError, "response URLs"):
                live.finish(self.root, run["run"])
        put(out / "results.json", [checked])
        with self.assertRaisesRegex(ValueError, "missing results"):
            live.finish(self.root, run["run"])
        oversized = script.with_name("oversized.py")
        with oversized.open("wb") as helper:
            helper.truncate(live.DEFAULT_ARTIFACT_LIMIT + 1)
        put(out / "results.json", [{**checked, "scripts": ["helpers/oversized.py"]}, unresolved])
        with self.assertRaisesRegex(ValueError, "attachment size"):
            live.finish(self.root, run["run"])
        self.assertTrue(oversized.exists())
        self.assertFalse(Path(run["output"]).exists())
        put(out / "results.json", [checked, {k: v for k, v in unresolved.items() if k != "response_urls"}])
        report = live.finish(self.root, run["run"]).read_text()
        self.assertIn("helpers/check%20access.py", report)
        self.assertIn(self.url + "/orders/fixture", report)
        self.assertIn("advantage:AF-001", report)
        self.assertFalse((Path(run["output"]) / "intermediate.log").exists())
        self.assertEqual((Path(run["output"]) / "helpers/check access.py").read_bytes(), script.read_bytes())
        publication = json.loads((Path(run["output"]) / "results.json").read_text())
        self.assertEqual(publication["results"], [checked, unresolved])
        self.assertEqual((Path(run["output"]) / publication["sources"]["audit"]).resolve(),
                         self.audit / "report/security-report.json")
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_decisive_response_urls_must_map_to_the_credited_services(self):
        gateway = "https://lab.example/api"
        billing = gateway + "/billing"
        put(self.config, {"endpoints": [{"url": url, "service": name} for url, name in
                                        ((gateway, "gateway"), (billing, "billing"))]})
        run = self.legacy_direct()
        row = {"cases": [item["id"] for item in json.loads(Path(run["input"]).read_text())["cases"]],
               "endpoints": [gateway], "attack_path": "Request the fixture.", "observation": "Peer response.",
               "scripts": []}
        results = Path(run["workspace"]) / "results.json"
        for outcome in ("reproduced", "contradicted"):
            for urls in ([], [gateway + "-old"], [billing + "/item"], [gateway + "/%62illing/item"], ["https://other.lab.example/api"],
                         ["https://lab.example:8443/api"], [gateway + "/%2e%2e/other"],
                         [gateway + "/billing%2fitem"]):
                with self.subTest(outcome=outcome, urls=urls):
                    put(results, [{**row, "outcome": outcome, "response_urls": urls}])
                    with self.assertRaises(ValueError):
                        live.finish(self.root, run["run"])
                    self.assertFalse(Path(run["output"]).exists())
        responses = ["https://LAB.example:443/api/orders", billing + "/item"]
        put(results, [{**row, "outcome": "reproduced", "endpoints": [gateway, billing], "response_urls": responses}])
        report = live.finish(self.root, run["run"]).read_text()
        self.assertTrue(all(url in report for url in responses))

    def test_lab_services_and_probe_paths_do_not_require_predeclared_routes(self):
        put(self.config, {"endpoints": [{"url": self.url, "repo": "shop"},
                                        {"url": "tcp://db.lab:5432", "service": "database"}]})
        run = self.legacy_direct()
        distinct = ["https://login.lab/callback", "tcp://db.lab:5432", self.url + "/..%2fprivate"]
        row = {"cases": [c["id"] for c in json.loads(Path(run["input"]).read_text())["cases"]],
               "response_urls": [distinct[0] + "?request=fixture#done", *distinct[1:]],
               "attack_path": "Follow the login callback and read the fixture.",
               "observation": "The authenticated peer could read the fixture.", "outcome": "reproduced"}
        put(Path(run["workspace"]) / "results.json", [row])
        report = live.finish(self.root, run["run"])
        saved = json.loads(report.with_name("results.json").read_text())["results"][0]
        self.assertEqual(saved["response_urls"], distinct)
        self.assertEqual(saved["endpoints"], ["https://login.lab", "tcp://db.lab:5432", "http://127.0.0.1:8080"])
        self.assertNotIn("request=fixture", report.read_text())

    def test_large_probe_output_does_not_block_the_producer_or_leak_a_partial_line(self):
        command = ["bash", "-o", "pipefail", "-c",
                   """python3 -c 'print("good"); print("Set-Cookie: " + "X"*2000000); exit(17)' | python3 "$1" --stream""",
                   "fixture", str(ROOT / "scripts/redact-output.py")]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 17)
        self.assertIn("good", result.stdout)
        self.assertIn("truncated", result.stdout)
        self.assertNotIn("XXXX", result.stdout)

    def test_launcher_preserves_the_operators_tool_directories_for_live_probes(self):
        env = {**os.environ, "HOME": str(self.root / "lab home"), "XDG_CONFIG_HOME": str(self.root / "lab config")}
        env.pop("CARGO_HOME", None)
        command = '''source "$1"
harness_setup_containment "$2" --live-host
test "$HOME" = "$2/.harness/home"
test "$VULNOPS_LIVE_HOST_HOME" = "$2/lab home"
test "$VULNOPS_LIVE_HOST_XDG_CONFIG_HOME" = "$2/lab config"
test -z "$VULNOPS_LIVE_HOST_CARGO_HOME"
'''
        subprocess.run(["bash", "-ec", command, "fixture", str(ROOT / "scripts/harness-lib.sh"), str(self.root)],
                       env=env, check=True)

    def test_rendered_reports_require_completed_controls_or_a_retired_bundle(self):
        def embed(base, kind):
            path = base / "report/security-report.json"
            metadata = dict(execution_kind=kind, repository="shop", repositories=[], model_routing={}, producer_routes={})
            if kind == "advantage":
                metadata.update(mode="deep", source={"source_run_id": self.audit.name})
            put(path, {**json.loads(path.read_text()), "publication": metadata})

        for base, kind, name in ((self.audit, "audit", "run-manifest.json"),
                                 (self.adv, "advantage", "advantage-manifest.json")):
            with self.subTest(kind=kind):
                embed(base, kind)
                (base / name).unlink()
                pending = self.runs / (base.name + "-newer")
                bundle(pending, kind)
                embed(pending, kind)
                for state in ({"run_id": pending.name, "status": "incomplete"},
                              {"run_id": "different-run", "status": "complete"}):
                    put(pending / name, state)
                    self.assertEqual(live.discover(self.runs, kind, self.audit.name), base)
                    args = [pending] if kind == "audit" else [self.audit, pending]
                    with self.assertRaisesRegex(ValueError, "complete"):
                        live.prepare(self.root, *args)
                    self.assertFalse((self.root / "work/live-verification").exists())
                put(pending / name, {"run_id": pending.name, "status": "complete"})
                self.assertEqual(live.discover(self.runs, kind, self.audit.name), pending)
                put(pending / name, {"run_id": pending.name, "status": "incomplete"})
        self.assertEqual(self.prepare()["sources"], [str(self.audit), str(self.adv)])

    def test_engine_intake_uses_completed_audit_with_one_target_file(self):
        for engine in ("artex", "antifox", "strix"):
            with self.subTest(engine=engine), patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
                prepared = live.prepare(self.root, engine=engine)
                data = json.loads(Path(prepared["input"]).read_text())
                self.assertEqual(prepared["sources"], [str(self.audit), str(self.adv)])
                self.assertEqual(prepared["case_count"], 3)
                self.assertEqual(data["scope"]["targets"], [
                    {"host": "127.0.0.1", "protocol": "tcp", "networks": ["127.0.0.1/32"], "ports": [[8080, 8080]]}])
                self.assertEqual(data["engine"], engine)
                self.assertFalse((self.root / "context/live-scope.json").exists())

    def test_case_reconciliation_preserves_severity_without_native_findings(self):
        for engine in ("artex", "antifox", "strix"):
            with self.subTest(engine=engine), patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
                run = live.prepare(self.root, engine=engine)
                path = Path(run["workspace"]) / "results.json"
                records = dict(receipts=[], observations=[], replays={}, limitations=[])
                blocked = dict(cases=["audit:F-001", "advantage:AF-001"], outcome="unresolved",
                               disposition="environment_blocked", attack_path="Owner then peer.",
                               observation="Only the owner can sign in.", next_step="Supply a second | isolated user.")
                untouched = dict(blocked, cases=["sast:open"], disposition="untested",
                                 observation="No probe ran.", next_step="Exercise the authorized route.")
                for change in (dict(disposition="contradicted"), dict(replay_status="reproduced"), dict(next_step=" "), dict(observation=""),
                               dict(response_urls=[self.url]), dict(replays=["other"]), dict(source_severity="low"),
                               dict(cases=["audit:F-001"]), dict(next_step="Authorization: Bearer synthetic-fixture-value")):
                    put(path, [blocked, dict(untouched, **change)])
                    with self.assertRaises(ValueError):
                        live.finish(self.root, run["run"], bundle=records)
                put(path, [blocked, {k: v for k, v in untouched.items() if k != "disposition"}])
                with self.assertRaisesRegex(ValueError, "disposition"):
                    live.finish(self.root, run["run"], bundle=records)
                put(path, [blocked, dict(untouched, replay_status="not_performed")])
                report = live.finish(self.root, run["run"], bundle=records).read_text()
                metrics = json.loads((Path(run["output"]) / "metrics.json").read_text())
                self.assertEqual(metrics["disposition_counts"], {"environment_blocked": 2, "untested": 1})
                self.assertEqual(metrics["replay_counts"], {"unavailable": 2, "not_performed": 1})
                self.assertIsNone(metrics["accepted_findings"])
                self.assertEqual(metrics["outcome_counts"]["unresolved"], 3)
                rows = metrics["risk_assessments"]
                self.assertEqual({r["id"]: r["source_severity"] for r in rows},
                                 {"audit:F-001": "high", "sast:open": "medium", "advantage:AF-001": "critical"})
                self.assertTrue(all(not r["native"] and r["service_risk"] is None for r in rows))
                self.assertEqual(rows[1]["reason"], blocked["observation"])
                self.assertEqual(rows[2]["next_step"], untouched["next_step"])
                self.assertIn(r"Supply a second \| isolated user.", report)
                self.assertIn("| advantage:AF-001 via F-001 | environment blocked | critical |", report)

    def test_direct_publication_cannot_race_a_running_probe(self):
        from live_supervisor import OwnerBusy, host_lock
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            run = live.prepare(self.root, case_id="audit:F-001")
        working = Path(run["workspace"]).parent
        with host_lock(working / "authority", working / "direct.lock"), self.assertRaises(OwnerBusy):
            live.finish(self.root, run["run"])
        self.assertFalse(Path(run["output"]).exists())

    def test_legacy_runs_can_finish_without_guessing_from_observation_text(self):
        run = live.prepare(self.root, engine="strix")
        path = Path(run["input"])
        data = json.loads(path.read_text())
        del data["case_reconciliation"], data["investigation_version"]
        (path.parent / "investigation-origin.json").unlink()
        put(path, data)
        put(Path(run["workspace"]) / "results.json", [dict(cases=[c["id"] for c in data["cases"]],
            outcome="unresolved", attack_path="Check read access.", observation="Blocked or untested.")])
        report = live.finish(self.root, run["run"], bundle=dict(receipts=[], observations=[], replays={}, limitations=[]))
        self.assertIn("3 without a recorded disposition (legacy)", report.read_text())

    def test_investigation_only_admits_selected_eligible_case(self):
        for engine in ("direct", "artex", "antifox", "strix", "both"):
            with self.subTest(engine=engine), patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
                prepared = live.prepare(self.root, engine=engine, case_id="advantage:AF-001")
                data = json.loads(Path(prepared["input"]).read_text())
                self.assertEqual([case["id"] for case in data["cases"]], ["advantage:AF-001"])
                self.assertIn("only the requested case", data["limitations"][-1])
                with self.assertRaisesRegex(ValueError, "not eligible"):
                    live.prepare(self.root, engine=engine, case_id="sast:closed")

    def test_direct_enforces_target_identity_and_exclusions(self):
        endpoint = {"url": self.url, "repo": "shop"}
        put(self.config, {"application": "wrong", "endpoints": [endpoint]})
        with self.assertRaisesRegex(ValueError, "application differs"):
            self.prepare()
        deny = {"host": "127.0.0.1", "protocol": "tcp", "ports": [8080]}
        put(self.config, {"endpoints": [endpoint], "exclusions": [deny]})
        with self.assertRaisesRegex(ValueError, "no starting route"):
            self.prepare()
        allowed = {**endpoint, "url": "http://127.0.0.1:8081/ok"}
        put(self.config, {"endpoints": [endpoint, allowed], "exclusions": [deny]})
        run = self.prepare()
        self.assertTrue(run["scoped"])
        self.assertEqual(json.loads(Path(run["input"]).read_text())["endpoints"], [allowed])
        put(self.config, {"endpoints": [endpoint]})
        put(self.config.with_name("live-scope.json"), {"application": "shop", "targets": [{**deny, "ports": [8081]}]})
        with self.assertRaisesRegex(ValueError, "no starting route"):
            self.prepare()

    def test_empty_and_ordinary_only(self):
        bundle(self.audit, "audit")
        put(self.audit / live.SAST, [])
        manifest = self.adv / "advantage-manifest.json"
        put(manifest, {**json.loads(manifest.read_text()), "source_run_id": "unrelated"})
        run = self.prepare()
        self.assertEqual(run["sources"], [str(self.audit)])
        self.assertEqual(run["case_count"], 0)
        put(self.config, {"endpoints": [{"service": "shop", "url": "https://offline.invalid/"}]})
        for engine in ("artex", "antifox", "strix", "both"):
            with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}), patch("socket.getaddrinfo", side_effect=AssertionError):
                empty = live.prepare(self.root, engine=engine)
            self.assertEqual(empty["case_count"], 0)
            self.assertTrue((Path(empty["output"]) / "report.md").is_file())
            self.assertFalse((Path(empty["workspace"]) / "engine-runs.json").exists())
        self.assertIn("No environment-dependent", (Path(run["output"]) / "report.md").read_text())
        with self.assertRaisesRegex(ValueError, "linked"):
            live.prepare(self.root, self.audit, self.adv)

    def test_endpoint_contract(self):
        invalid = [{"url": self.url}, {"url": self.url, "repo": "../shop"}, {"url": self.url, "repo": "missing"},
                   {"url": self.url, "service": " "}, {"url": "http://name:pass@host", "service": "web"},
                   {"url": "https://host:99999", "repo": "."}, {"url": "file:///tmp/item", "repo": "."}]
        for endpoint in invalid:
            with self.subTest(endpoint=endpoint):
                put(self.config, {"endpoints": [endpoint]})
                with self.assertRaises(ValueError):
                    live.endpoints(self.root)
        put(self.config, {"endpoints": [{"url": self.url, "service": "API"}, {"url": self.url, "repo": "."}]})
        self.assertEqual(len(live.endpoints(self.root)), 2)
        (self.root / "target/escape").symlink_to(self.root)
        put(self.config, {"endpoints": [{"url": self.url, "repo": "escape"}]})
        with self.assertRaises(ValueError):
            live.endpoints(self.root)

    def test_changed_advantage_dossier_and_unreviewed_sast(self):
        put(self.adv / "synthesis/findings.json", {"findings": [{"id": "AF-001", "title": "Wrong claim"}]})
        with self.assertRaisesRegex(ValueError, "published Advantage review"):
            self.prepare()
        put(self.audit / live.SAST, [{"id": "unreviewed", "title": "Lead", "verification_level": "environment_required"}])
        cases, limits = live.ordinary_cases(live.read_publication(self.audit))
        self.assertEqual(len(cases), 1)
        self.assertIn("lacks a supporting source review", limits[0])

    def test_native_session_uses_host_tool_and_authored_helper(self):
        import shutil
        if not shutil.which("node") or not shutil.which("curl"):
            self.skipTest("host fixture needs node and curl")
        probe = subprocess.run(["bash", ROOT / "scripts/probe-bubblewrap.sh"], capture_output=True)
        if probe.returncode:
            self.skipTest("host namespaces unavailable")
        for name in ("scripts", "schemas", ".omp/main"):
            shutil.copytree(ROOT / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        (self.root / ".harness").mkdir()
        result = subprocess.run(["node", ROOT / "tests/live_verification_session.mjs", self.root],
                                env={**os.environ, "VULNOPSV3_ROOT": str(self.root), "VULNOPS_APPLICATION_NAME": ""},
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.repo / "write-attempt").exists())
        self.assertEqual((self.audit / "report/security-report.md").read_text(), "Published report")
