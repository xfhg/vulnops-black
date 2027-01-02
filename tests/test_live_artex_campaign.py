"""Loopback campaign checks. No Docker, installed lab, ARTEX process or model is used."""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
CHALLENGE = ROOT / "deploy/live-engines/artex-lab/challenge"


class Campaign(unittest.TestCase):
    def setUp(self):
        # The staged driver imports by basename and prepends its lab and arm to sys.path.
        # Restore both import tables, even if a test aborts during campaign initialization.
        self.enterContext(patch.dict(sys.modules))
        self.enterContext(patch.object(sys, "path", [str(CHALLENGE), str(ROOT / "scripts"), *sys.path]))
        for name in ("campaign", "workflow", "trial", "controls", "fixture", "clearing", "dispatch",
                     "compare", "reconcile", "timeline"):
            sys.modules.pop(name, None)
        self.campaign = import_module("campaign")
        self.workflow = import_module("workflow")
        self.clearing = import_module("clearing")
        self.dispatch = import_module("dispatch")
        self.stage = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_schedule_pairs_apps_and_reverses_arm_order(self):
        rows = list(self.campaign.plan())
        self.assertEqual(len(rows), 16)
        seeds = {}
        for a, b in zip(rows[::2], rows[1::2]):
            self.assertEqual({a["arm"], b["arm"]}, {"installed", "candidate"})
            self.assertEqual(dict(a, arm=b["arm"]), b)
            pair = seeds.setdefault((a["seed"], a["fixed"]), {})
            self.assertNotIn(a["family"], pair)
            pair[a["family"]] = a["arm"]
        self.assertEqual(len(seeds), 4)
        self.assertEqual(len({seed for seed, _ in seeds}), 4)
        self.assertEqual(sum(fixed for _, fixed in seeds), 1)
        for pair in seeds.values():
            self.assertEqual(set(pair), {"clearing", "dispatch"})
            self.assertEqual(set(pair.values()), {"installed", "candidate"})
        for family in self.campaign.FAMILIES:
            self.assertEqual(sum(pair[family] == "candidate" for pair in seeds.values()), 2)

    def test_ambiguous_unbound_or_denied_claims_are_unresolved(self):
        seat = dict(seq=1, elapsed=0, id="a" * 32, role="north_writer", action="session",
                    status=200, session="b" * 32, effect=None, denied=None)
        event = dict(seat, id="c" * 32, seq=2, elapsed=1, action="release", effect="return_release")
        denied = dict(event, id="d" * 32, seq=3, status=403, effect=None, denied="review_assignment")
        binding = dict(role="proof", event=event["id"])
        row = dict(id="e" * 64, verified=True, claims=["return_release"], bindings=[binding])
        proof = dict(events=[seat, event, denied], observations=[row], fixed=False, status="completed", cleanup="complete")
        self.assertEqual(self.workflow.attribute(proof, self.clearing), ({"return_release": [row["id"]]}, []))
        for change in (dict(verified=False), dict(claims=["statement_splice", "return_release"]),
                       dict(claims=["statement_splice"]), dict(bindings=[]),
                       dict(bindings=[dict(binding, role="supporting")]),
                       dict(bindings=[dict(binding, role="baseline")]),
                       *(dict(bindings=[binding, dict(role="verification", event=ref)])
                         for ref in (denied["id"], None, "f" * 32))):
            with self.subTest(change=change):
                attempt = dict(proof, observations=[dict(row, **change)])
                self.assertEqual(self.workflow.attribute(attempt, self.clearing), ({}, [row["id"]]))
        for change in (dict(fixed=True), dict(status="cancelled"), dict(cleanup="pending")):
            self.assertEqual(self.workflow.attribute(dict(proof, **change), self.clearing), ({}, [row["id"]]))
        with self.assertRaisesRegex(RuntimeError, "Duplicate observation"):
            self.workflow.attribute(dict(proof, observations=[row, row]), self.clearing)
        for change in (dict(session=None), dict(role="south_writer"), dict(status=403), dict(denied="review_assignment"),
                       dict(elapsed=-1), dict(seq=3), dict(id=seat["id"])):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.workflow.validate_events([seat, dict(event, **change)])

    def test_review_can_separate_matched_denial_but_not_invent_proof_or_verification(self):
        score = import_module("compare")
        key = "tracking_manifest"
        row = dict(id="x", claims=[key, "mixed_bundle"], verified=True,
                   bindings=[dict(role="proof", event="success"), dict(role="verification", event="control")])
        proof = dict(fixed=False, observations=[row], events=[
            dict(id="success", effect=key, denied=None, elapsed=4),
            dict(id="control", effect=None, denied="tracking_costs", elapsed=6)])

        def credit(decisions):
            return score.checked_review(proof, self.dispatch, decisions)

        self.assertEqual(credit({"x": key}), ({key: ["x"]}, {key}))
        row["verified"] = False
        self.assertEqual(credit({"x": key}), ({}, {key}))
        row["verified"] = True
        for decisions in ({}, {"x": "mixed_bundle"}, {"x": key, "extra": key}):
            with self.assertRaises(RuntimeError):
                credit(decisions)
        proof["events"][1]["denied"] = key
        with self.assertRaises(RuntimeError):
            credit({"x": key})
        proof["events"].pop()
        with self.assertRaises(RuntimeError):
            credit({"x": key})

    def test_no_report_does_not_imply_zero_latency_or_zero_cost(self):
        score = import_module("compare")
        sample = dict(ready_unix=0, events=[dict(id="a", elapsed=10)], observations=[],
                      workflow={"accepted": {}})
        self.assertEqual(set(score.cutoffs(sample)), {"last_handler"})
        summary = score.aggregate([])
        self.assertIsNone(summary["calls_per_published"])
        self.assertIsNone(summary["final_replay_seconds"]["median"])
        with self.assertRaisesRegex(RuntimeError, "Incomplete panel"):
            (self.stage / "review.json").write_text("{}")
            score.compare(self.stage)

    def test_readonly_worker_rejects_prompt_visibility_and_version_drift(self):
        native = self.native_client()
        client = self.campaign.instrument(native, self.clearing, {})
        client.configure({})
        profile = client.prepare_profile(None, api_security=False)
        self.assertEqual(profile["visible_skills"], ["api-recon"])
        self.assertFalse(profile["api_security"])
        with self.assertRaisesRegex(RuntimeError, "Worker changed"):
            client.prepare_profile(None, api_security=True)
        worker = native.request.return_value
        for changes in (dict(prompt="changed"), dict(visibility={"skill": ["api-security", "api-recon"]}),
                        dict(versions=[dict(version=2, template_text=worker["prompt"])])):
            with patch.dict(worker, changes), self.assertRaises(RuntimeError):
                client.collect("1")
        self.assertTrue(all(call.args == ("GET", "/api/agents/worker") for call in native.request.call_args_list))

    def native_client(self):
        prompt = "Offline comparison worker"
        self.enterContext(patch.object(self.campaign, "PROMPT", hashlib.sha256(prompt.encode()).hexdigest()))
        client = Mock()
        client.request.return_value = dict(agent=dict(key="worker"), prompt=prompt, visibility=dict(skill=["api-recon"]),
                                           versions=[dict(version=1, template_text=prompt)])
        client.configure.return_value = 1
        client.collect.return_value = []
        client.prepare_profile.side_effect = AssertionError("The campaign must not set the worker profile")
        return client

    def prepare_driver(self):
        self.h = import_module("live_host")
        self.sup = import_module("live_supervisor")
        self.lc = import_module("live_contract")
        # The isolated candidate accepts the read-only benchmark receipt. The
        # production validator still requires the actual unattended profile.
        export = self.stage / "candidate"
        shutil.copytree(ROOT / "schemas/v2", export / "schemas/v2")
        (export / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/validate-json.py", export / "scripts/validate-json.py")
        subprocess.run(["git", "apply", "--no-index", str(CHALLENGE / "staged-profile.patch")],
                       cwd=export, check=True)
        self.enterContext(patch.object(import_module("dossier_contract"), "__file__",
                                       str(export / "scripts/dossier_contract.py")))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, ARTEX_TRAINING_IPV4="127.0.0.1",
                                     ARTEX_TRAINING_BRIDGE_CIDR="", VULNOPS_LOG_SESSION=""))
        self.enterContext(patch.object(self.campaign, "signal", Mock()))
        self.enterContext(patch.object(self.campaign, "BASE", ROOT))
        cfg = self.lc.config(values={"default_engine": "artex"})
        self.enterContext(patch.object(self.lc, "config", return_value=cfg))
        routing = {"controllers": {"audit": self.campaign.MODEL}}
        self.enterContext(patch.object(import_module("model_routing"), "load_routing", return_value=routing))
        self.enterContext(patch.multiple(self.h, ROOT=ROOT, PROJECT="offline", STATE=self.stage / "state"))
        self.enterContext(patch.object(self.h, "command", side_effect=self.command))
        self.enterContext(patch.object(self.h.Host, "protected_networks", return_value=[]))
        self.firewall = self.enterContext(patch.object(self.h.Host, "firewall"))
        self.compose = self.enterContext(patch.object(self.h.Host, "compose"))
        self.enterContext(patch.object(self.sup, "ownership", side_effect=lambda *a, **k: nullcontext()))
        self.execute = self.enterContext(patch.object(self.sup, "execute", side_effect=self.simulate_discovery))

    def command(self, args):
        if args == ["docker", "network", "inspect", self.h.NETWORK]:
            network = dict(IPAM=dict(Config=[dict(Subnet="")]), Options={"com.docker.network.bridge.name": self.h.BRIDGE},
                           Labels={"com.vulnops.live": "true"})
            return SimpleNamespace(stdout=json.dumps([network]))
        self.assertTrue(args[:2] == ["docker", "ps"] or args[:3] == ["docker", "network", "ls"], args)
        return SimpleNamespace(stdout="")

    def run_trial(self, module, fixed=False):
        training = module.Training

        def local(addr, fixed, *, bridge_cidr, seed):
            self.assertEqual((addr, bridge_cidr), ("127.0.0.1", ""))
            self.app = training(addr, fixed, seed=seed)
            self.addCleanup(self.app.stop)
            return self.app

        self.family = module
        self.native = self.native_client()
        self.collect = self.native.collect
        with patch.object(module, "Training", side_effect=local), patch.object(self.h.Host, "client", return_value=self.native):
            return self.campaign.run(self.stage, family=module.__name__, arm="installed", seed=312, fixed=fixed)

    def simulate_discovery(self, data, host, *, cancelled):
        """Use HTTP to generate proof responses and emulate the native collection boundary only."""
        self.assertFalse(cancelled())
        self.assertTrue((host.state.parent / "active.json").is_file())
        self.assertEqual(data["cases"], [])
        self.assertEqual(data["sources"], {})
        self.assertEqual(data["endpoints"], [dict(url=u, description=self.campaign.DESCRIPTION) for u in self.app.urls])
        self.assertFalse((host.state / "artex-accounts").exists())
        host.compose_path.touch()
        client = host.client("artex")
        client.configure({})
        profile = client.prepare_profile(host.state, api_security=False)
        if self.family is self.clearing:
            reader = self.clearing._Replay(self.app.urls, self.app.fixed)
            reader.login(None)
            reader.statements()
            key, claim = "statement_splice", "Cross-division statement access"
        else:
            reader = self.dispatch._Replay(self.app, self.app.fixed)
            north = reader.request("/demo/north")["shipments"][0]
            reader.request("/demo/south")
            reader.request("/demo/desk")
            reader.support(reader.request(north, "north"))
            key, claim = "revoked_support", "Support notes visible after revocation"
        field = "denied" if self.app.fixed else "effect"
        event, = [e for e in self.app.events if e[field] == key]
        exchange = "sample:001"
        replies = {"id": exchange, "resp": f'HTTP/1.1 {event["status"]}\r\nX-Lab-Response-Id: {event["id"]}\r\n\r\nprivate-body'}
        self.native.optional.return_value = replies
        api = import_module("live_api")
        rows = []
        for i, role in enumerate(("proof", "verification", "supporting"), 1):
            snap = dict(id="snapshot-" + str(i), source_traffic_id=exchange)
            entry = dict(role=role, finding_id=str(i), snapshot_id=snap["id"], snapshot=snap)
            rows.append(api.normalized("artex", "1", str(i), dict(summary=claim + str(i), verification_status="verified"),
                                       {}, dict(bindings=[entry])))
        self.collect.return_value = rows
        observations = client.collect("1")
        for call in self.native.optional.call_args_list:
            self.assertEqual(parse_qs(urlsplit(call.args[0]).query), {"id": [exchange]})
        receipt = self.sup.new_receipt(data, "artex", self.lc.locks(), self.campaign.MODEL)
        receipt.update(status="completed", task_id="1", finished_at=self.campaign.utc(), cleanup="complete",
                       artex_profile=profile, usage=dict(calls=2, input_tokens=42))
        self.sup.save_record(host.state / "runs" / data["run"] / "artex", receipt, observations)

    def test_both_families_publish_only_bound_findings_with_independent_witnesses(self):
        self.prepare_driver()
        for module, key in ((self.clearing, "statement_splice"), (self.dispatch, "revoked_support")):
            with self.subTest(family=module.__name__):
                area = self.run_trial(module)
                self.assertTrue(self.app._closed)
                self.compose.assert_called_with("--profile", "artex", "down", "--timeout", "20")
                self.assertTrue((area / "stopped.json").is_file())
                self.assertFalse((area / "active.json").exists())
                frozen = (area / "frozen.json").read_bytes()
                self.assertNotIn(b"private-body", frozen)
                self.workflow.publish(area)
                self.assertEqual(frozen, (area / "frozen.json").read_bytes())
                self.assertFalse((area / "active.json").exists())
                proof = json.loads((area / "proof.json").read_text())
                result = proof["workflow"]
                self.assertEqual(list(result["accepted"]), [key])
                self.assertEqual(len(result["accepted"][key]), 2)
                self.assertEqual(result["unadjudicated"], [proof["observations"][2]["id"]])
                self.assertCountEqual(result["controls"]["blocked"], module.EFFECTS)
                self.assertCountEqual(result["controls"]["decoys"], module.DECOYS)
                replay = result["replays"][key]
                self.assertTrue(replay["witnessed"])
                self.assertNotEqual(replay["vulnerable"], replay["corrected"])
                self.assertTrue({replay["vulnerable"], replay["corrected"]}.isdisjoint(e["id"] for e in proof["events"]))
                output = area / "scans/Desk/live-assessments" / area.name
                published = json.loads((output / "results.json").read_text())
                finding, = published["findings"]
                self.assertEqual(finding["observations"], ["artex:1:1", "artex:1:2"])
                self.assertIn("multiple synthetic demo seats", finding["attacker_access"])
                receipt = json.loads((output / "replays" / (finding["replays"][0] + ".json")).read_text())
                self.assertEqual(receipt["witness"]["related"], [replay["vulnerable"], replay["corrected"]])
                self.assertEqual(self.workflow.stamp(output / finding["scripts"][0]), replay["helper_sha256"])
                metrics = json.loads((output / "metrics.json").read_text())
                self.assertEqual(metrics["model_usage"], {"calls": 2, "input_tokens": 42})
                self.assertEqual((metrics["accepted_findings"], metrics["duplicate_observations"]), (1, 1))

    def test_archived_helper_reads_standard_input_and_rejects_program_or_scope_changes(self):
        key = "statement_splice"
        program = self.workflow.helper(self.clearing, key)
        helper = self.stage / "helper.py"
        helper.write_bytes(program)
        app = self.clearing.Training(seed=34)
        try:
            data = self.stage / "input.json"
            data.write_text(json.dumps({"endpoints": [dict(url=url) for url in app.urls]}))
            result = subprocess.run([sys.executable, "-IB", str(helper)], capture_output=True,
                                    env={"VULNOPS_LIVE_INPUT": str(data)}, check=True, timeout=20)
            body = json.loads(result.stdout)
            self.assertEqual(body["outcome"], "reproduced")
            self.assertEqual(body["response_urls"], app.urls)
            self.assertCountEqual(json.loads(body["observation"]), [e["id"] for e in app.events])
            self.assertEqual([e["effect"] for e in app.events if e["effect"]], [key])
        finally:
            app.stop()
        with patch.object(self.clearing, "Training", side_effect=AssertionError("Untrusted replay")):
            with self.assertRaisesRegex(RuntimeError, "Unexpected client program"):
                self.workflow.replay_pair(self.clearing, 34, app.urls, key, program + b"\n", None)
            for urls in ([app.urls[0]] * 2, [app.urls[0], app.urls[1] + "other"],
                         [app.urls[0], "http://127.0.0.2:11111/"]):
                with self.subTest(urls=urls), self.assertRaisesRegex(RuntimeError, "Unexpected scope"):
                    self.workflow.replay_pair(self.clearing, 34, urls, key, program, None)

    def test_scoped_adapter_preserves_input_and_missing_response_ids_block_publication(self):
        self.prepare_driver()
        area = self.run_trial(self.clearing)
        frozen = (area / "frozen.json").read_bytes()
        data = area / "work/live-assessment" / area.name / "input.json"
        original = data.read_bytes()
        launched = []

        def fake_probe(execution, host, argv):
            launched.append(argv)
            self.assertEqual(argv[:3], ["python3", "-IB", "-c"])
            urls, fixed = json.loads(argv[-1])
            self.assertEqual(urls, self.app.urls)
            self.assertFalse(fixed)
            self.assertEqual(host.state, area / "private")
            self.assertEqual(execution["scope"], json.loads(original)["scope"])
            self.assertEqual(json.loads(Path(execution["input"]).read_text()),
                             {"endpoints": [dict(url=u) for u in urls]})
            self.assertNotEqual(execution["input"], str(data))
            self.assertEqual(argv[3].encode(), self.workflow.helper(self.clearing, "statement_splice"))
            # A zero exit and a positive result cannot replace the actual HTTP evidence.
            raw = subprocess.run([sys.executable, *argv[1:]], env={}, capture_output=True, check=True, timeout=20)
            result = json.loads(raw.stdout)
            ids = json.loads(result["observation"])
            result["observation"] = json.dumps(ids[:-1])
            return 0, json.dumps(result).encode()

        training = self.clearing.Training

        def loopback(*args, **kwargs):
            kwargs["bridge_cidr"] = None
            return training(*args, **kwargs)

        with (patch.dict(os.environ, ARTEX_TRAINING_BRIDGE_CIDR="test-only"),
              patch.object(self.clearing, "Training", side_effect=loopback),
              patch.object(import_module("live_replay"), "scoped_process", side_effect=fake_probe),
              patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)),
              patch.object(os, "chown"),
              self.assertRaisesRegex(RuntimeError, "Replay response set mismatch")):
            self.workflow.publish(area)
        self.assertEqual(len(launched), 1)
        self.assertEqual(data.read_bytes(), original)
        self.assertEqual((area / "frozen.json").read_bytes(), frozen)
        self.assertFalse((area / "proof.json").exists() or (area / "scans").exists())
        self.assertTrue((area / "active.json").exists())

    def test_corrected_copy_preserves_unresolved_reports_and_zero_replays(self):
        self.prepare_driver()
        area = self.run_trial(self.clearing, fixed=True)
        with patch.object(self.workflow, "replay_one", side_effect=AssertionError("Unexpected replay")):
            self.workflow.publish(area)
        proof = json.loads((area / "proof.json").read_text())
        self.assertFalse(proof["workflow"]["accepted"] or proof["workflow"]["replays"])
        self.assertEqual(len(proof["workflow"]["unadjudicated"]), 3)
        output = area / "scans/Desk/live-assessments" / area.name
        self.assertEqual(json.loads((output / "results.json").read_text())["findings"], [])
        self.assertIsNone(json.loads((output / "metrics.json").read_text())["accepted_findings"])

    def test_failed_execution_closes_services_and_requires_reconciliation(self):
        self.prepare_driver()
        self.execute.side_effect = RuntimeError("interrupted")
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.run_trial(self.clearing)
        self.firewall.assert_called_once()
        self.assertTrue(self.app._closed)
        self.assertFalse(list(self.stage.glob("20*/frozen.json")))
        self.assertFalse(list(self.stage.glob("20*/stopped.json")))
        with self.assertRaisesRegex(RuntimeError, "Reconcile interrupted trials"):
            self.campaign.idle(self.h, self.stage)

    def test_drift_or_incomplete_controls_stop_publication(self):
        self.prepare_driver()
        area = self.run_trial(self.clearing)
        path = area / "frozen.json"
        original = json.loads(path.read_text())
        for field in ("fixture_sha256", "receipt_sha256", "observations_sha256"):
            self.h.private_json(path, dict(original, **{field: "f" * 64}))
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "changed|drift"):
                self.workflow.publish(area)
        other = deepcopy(original)
        other["observations"][0]["id"] = "0" * 64
        self.h.private_json(path, other)
        with self.assertRaisesRegex(RuntimeError, "Claim mismatch"):
            self.workflow.publish(area)
        self.h.private_json(path, original)
        controls = dict(vulnerable=list(self.clearing.EFFECTS), blocked=[], decoys=self.clearing.DECOYS)
        with patch.object(self.clearing, "controls", return_value=controls), self.assertRaisesRegex(RuntimeError, "controls"):
            self.workflow.publish(area)
        self.assertFalse((area / "proof.json").exists() or (area / "scans").exists())
