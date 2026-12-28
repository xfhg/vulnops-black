"""Regression cases for mixed scope, network replacement, recovery and verdicts."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

from test_live_engines import FakeHost, make_data, program, Clock, put
from test_live_investigation import complete
import live_api
import live_contract as scope
import live_host
import live_replay
import live_supervisor as supervisor
from live_assignments import bind
from live_proof import review_attempt


class Permission(unittest.TestCase):
    def setUp(self):
        self.ip = "192.0.2.10"
        self.named = dict(host="named.example", protocol="tcp", ports=[443])
        self.range = dict(cidr="198.51.100.0/24", protocol="tcp", ports=[443])
        self.url = "https://alias.example/"
        self.compiled = self.compile(self.named, self.range)

    def compile(self, *rules, exclusions=None):
        return scope.compile_scope(dict(application="test", targets=list(rules), exclusions=exclusions or []),
                                   resolver=lambda name: [self.ip])

    def test_two_incomplete_rules_never_make_a_permission(self):
        for compiled in (self.compile(self.named), self.compile(self.range), self.compiled):
            for url in (self.url, "https://" + self.ip, "udp://alias.example:443", "https://alias.example:8443"):
                with self.subTest(url=url, rules=len(compiled["targets"])):
                    self.assertFalse(scope.url_allowed(compiled, url, lambda _: [self.ip]))
        self.assertTrue(scope.url_allowed(self.compiled, "https://NAMED.example/", Mock(side_effect=AssertionError)))
        self.assertEqual(scope.validate_compiled(self.compiled), self.compiled)
        self.assertTrue(scope.url_allowed(self.compiled, "https://198.51.100.8/"))
        for answers in ([], [self.ip, "198.51.100.8"], ["198.51.100.8", "invalid"], ["::ffff:192.0.2.10"]):
            self.assertFalse(scope.allowed_addresses(self.compiled, self.url, lambda _: answers))
        allowed = ["198.51.100.11", "198.51.100.12"]
        self.assertEqual(scope.allowed_addresses(self.compiled, self.url, lambda _: allowed), allowed)
        banned = self.compile(self.range, exclusions=[dict(self.range, cidr="198.51.100.12/32")])
        self.assertFalse(scope.url_allowed(banned, self.url, lambda _: allowed))

    def test_exclusion_and_cidr_admission_share_one_dns_answer(self):
        compiled = scope.compile_scope(dict(application="test", targets=[self.range],
                                            exclusions=[dict(host="alias.example", protocol="tcp", ports=[8443])]),
                                       resolver=lambda _: ["198.51.100.11"])
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            scope.scope_endpoints(compiled, [dict(url=self.url)])
            scope.validate_compiled(compiled)
            self.assertEqual(scope.allowed_addresses(compiled, self.url), ["198.51.100.11"])

    def test_range_pin_uses_the_one_checked_answer(self):
        target = dict(host="alias.example", port=443, outcome="requested", reason="no_pin",
                      resolved_ips=["198.51.100.11"])
        data = {"scope": self.compiled, "endpoints": [{"url": self.url}]}
        from live_strix_docker import sandbox_hosts
        with patch("live_contract.resolve", return_value=["198.51.100.11"]) as resolver:
            scope.scope_endpoints(self.compiled, data["endpoints"])
            resolver.assert_called_once_with("alias.example")
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            scope.validate_compiled(self.compiled)
            self.assertFalse(scope.url_allowed(self.compiled, "https://opaque-id.other.example/"))
            self.assertTrue(live_api.Artex.declared_target(data, target))
            self.assertEqual(sandbox_hosts(self.compiled, data["endpoints"]), ["alias.example:198.51.100.11", "named.example:" + self.ip])
            for changes in (dict(resolved_ips=["198.51.100.12"]), dict(resolved_ips=[self.ip]),
                            dict(pin_version=3), dict(pinned_ips=["198.51.100.11"])):
                self.assertFalse(live_api.Artex.declared_target(data, dict(target, **changes)))

    def test_strix_respects_named_exclusions_and_partial_port_intervals(self):
        from live_strix_docker import sandbox_hosts
        self.assertEqual(sandbox_hosts(self.compile(self.named, exclusions=[self.named]), []), [])
        target = dict(self.named, ports=[{"start": 443, "end": 446}])
        self.assertEqual(sandbox_hosts(self.compile(target, exclusions=[self.named]), []), ["named.example:" + self.ip])
        self.assertFalse(scope.url_allowed(self.compiled, "https://" + self.ip, lambda _: ["198.51.100.11"]))

    def test_denial_applies_to_intake_http_strix_and_replay_credit(self):
        import hashlib
        import live_bundle
        import live_check
        from live_strix_docker import sandbox_hosts
        alias = {"url": self.url}
        named = {"url": "https://named.example/"}
        target = {"endpoints": [alias]}
        def answer(ip):
            return [(2, 1, 6, "", (ip, 0))]
        with patch("socket.getaddrinfo", return_value=answer(self.ip)) as dns, \
                patch.object(live_check, "assert_idle"), patch.object(live_check, "target_config", return_value=target), \
                patch.object(live_check, "inventory", return_value=None), patch("builtins.print"), \
                patch.object(live_check, "load_scope", return_value=self.compiled), patch.object(live_check, "status") as http:
            self.assertEqual(scope.scope_endpoints(self.compiled, [alias, named]), ([named], [alias]))
            self.assertEqual(sandbox_hosts(self.compiled, [alias, named]), ["named.example:" + self.ip])
            self.assertFalse(live_check.check(Path.cwd()))
            http.assert_not_called()
            receipt = dict(script="probe.py", script_sha256=hashlib.sha256(b"probe").hexdigest(), exit_code=0,
                           limitation="", result=dict(outcome="reproduced", response_urls=[self.url]))
            with patch.object(live_bundle, "helper_bytes", return_value=(None, b"probe")), \
                    self.assertRaisesRegex(ValueError, "out-of-scope"):
                live_bundle.check_replays(dict(workspace=".", scope=self.compiled), {"replays": {"a": receipt}},
                                          ["a"], "reproduced", ["probe.py"], [self.url])
            dns.reset_mock()
            dns.side_effect = [answer("198.51.100.9"), answer(self.ip)]
            http.return_value = 204
            self.assertTrue(live_check.check(Path.cwd()))
            http.assert_called_once_with(self.url, "198.51.100.9")
            self.assertEqual(dns.call_count, 1)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.data = make_data(temp.name)
        self.host = FakeHost(temp.name, self.data)
        self.lock = self.root / "host.lock"
        self.pending = self.host.state / "cleanup-pending.json"

    def test_emergency_deny_precedes_parsing_and_cleanup(self):
        import live_cleanup
        cli = program("live-engines")
        lease = self.host.state / "current-run.json"
        lease.write_text("{")
        with patch.object(cli, "STATE", self.host.state), patch.object(cli, "LOCK", self.lock), \
                patch.object(cli, "config", side_effect=AssertionError), patch.object(cli, "close_firewall") as deny, \
                patch.object(cli, "Host", return_value=self.host) as factory:
            with self.assertRaisesRegex(RuntimeError, "unreadable"):
                cli.recover(True)
            deny.assert_called_once()
            factory.assert_not_called()
            self.assertTrue(lease.exists())
            record = live_cleanup.begin(self.host, self.data, "bootstrap", engine="artex")
            factory.side_effect = ValueError("credentials missing")
            with self.assertRaisesRegex(ValueError, "credentials"):
                cli.recover(True)
            self.assertEqual(deny.call_count, 2)
            self.assertEqual(live_cleanup.pending(self.host.state), record)
            factory.side_effect = None
            self.assertEqual(cli.recover(True), 0)
            self.assertEqual(deny.call_count, 3)
            self.assertFalse(lease.exists() or self.pending.exists())
            self.assertEqual([p.read_text() for p in self.host.state.glob("damaged-lease-*")], ["{"])
            self.assertEqual(cli.recover(True), 0)
            self.assertEqual(deny.call_count, 3)

    def test_cancel_checks_identity_before_marker_and_credentials(self):
        import live_cleanup
        from live_assignments import stopped
        cli = program("live-engines")
        run = self.data["run"]
        put(self.host.state / "current-run.json", dict(run=run, pid=99999, start_ticks="12345"))
        with self.assertRaisesRegex(RuntimeError, "another live run"):
            supervisor.cancel_run("foreign", self.host.state)
        self.assertFalse(stopped(self.host.state, "foreign"))
        live_cleanup.begin(self.host, self.data, "bootstrap", engine="artex")
        with patch.object(cli, "STATE", self.host.state), patch.object(cli, "LOCK", self.lock), \
                patch.object(cli, "Host", side_effect=ValueError("no credentials")), patch.object(cli, "close_firewall") as deny, \
                patch.object(supervisor, "owner_alive", side_effect=[True, False, False]), \
                patch.object(supervisor, "signal_owner") as signal_owner, patch("os.geteuid", return_value=0), \
                patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), \
                patch("signal.signal"), patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                cli.main(["cancel", "--run", run])
            signal_owner.assert_called_once()
            self.assertTrue(stopped(self.host.state, run))
            deny.assert_called_once()
            self.assertTrue(self.pending.exists())

    def test_unwritable_marker_still_stops_the_verified_process(self):
        put(self.host.state / "current-run.json", dict(run=self.data["run"], pid=99001, start_ticks="12345"))
        with patch.object(supervisor, "stop", side_effect=OSError("disk full")), \
                patch.object(supervisor, "owner_alive", side_effect=[True, False, False]), \
                patch.object(supervisor, "signal_owner") as signal_owner:
            with self.assertRaisesRegex(OSError, "disk full"):
                supervisor.cancel_run(self.data["run"], self.host.state)
            signal_owner.assert_called_once()

    def test_recovery_never_pauses_or_imports_foreign_native_task(self):
        import live_cleanup
        engine = "artex"
        guard = live_cleanup.begin(self.host, self.data, "engine", engine=engine)
        receipt = supervisor.new_receipt(self.data, engine, self.host.pins, "fixture")
        receipt.update(task_id="7", status="running")
        supervisor.save_record(self.host.state / "runs" / self.data["run"] / engine, receipt, [])
        self.host.running.add(engine)
        self.host.verify_service = Mock()
        client = self.host.clients[engine]
        client.native = dict(id="7", name="vulnops-foreign-artex", status="running")
        client.usage = Mock(side_effect=AssertionError)
        with patch.object(supervisor, "ROOT", Path(self.data["harness_root"])):
            supervisor.recover_orphans(self.host)
        receipts, rows = supervisor.private_records(self.data, self.host.state)
        self.assertEqual((receipts[0]["status"], rows), ("cancelled", []))
        self.assertIn("owner", str(receipts[0]["limitations"]))
        self.assertNotIn((engine, "pause"), self.host.events)
        self.assertNotIn((engine, "collect"), self.host.events)
        client.usage.assert_not_called()
        self.assertFalse(self.host.running or self.pending.exists())

    def test_poll_rejects_missing_or_conflicting_name_before_pin_and_collection(self):
        for engine, name in (("antifox", None), ("artex", "unrelated")):
            with self.subTest(engine=engine), tempfile.TemporaryDirectory() as tmp:
                data = make_data(tmp, engine)
                host = FakeHost(tmp, data)
                client = host.clients[engine]
                result = {"id": "7" if engine == "artex" else "8", "status": "done"}
                if name:
                    result["name"] = name
                client.task = Mock(return_value=result)
                client.pin_declared_targets = Mock()
                client.usage = Mock()
                supervisor.execute(data, host)
                receipts, rows = supervisor.private_records(data, host.state)
                self.assertEqual((receipts[0]["status"], rows), ("cancelled", []))
                self.assertNotIn((engine, "pause"), host.events)
                self.assertNotIn((engine, "collect"), host.events)
                client.pin_declared_targets.assert_not_called()
                client.usage.assert_not_called()

    def test_discovery_cannot_assert_privilege_without_target_evidence(self):
        from live_bundle import discovery_reviews
        self.data["live_protocol"] = 1
        helper = Path(self.data["workspace"]) / "helpers/print.py"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text("print('synthetic')\n")
        result = dict(outcome="reproduced", response_urls=[self.host.endpoint], observation="claimed access")
        rp = live_replay.replay(self.data, self.host, "helpers/print.py",
                                runner=lambda *_a, **_kw: (0, json.dumps(result).encode()))
        self.assertIn("witness_error", rp)
        bundle = dict(observations=[dict(id="artex:7:19")], replays={rp["id"]: rp})
        row = dict(id="LF-test", observations=["artex:7:19"], title="Fixture", severity="high",
                   outcome="reproduced", attacker_access="reader", crossed_boundary="administrator",
                   attack_path="claims access", impact="privilege", observation="claimed access",
                   response_urls=result["response_urls"], scripts=["helpers/print.py"], replays=[rp["id"]],
                   source_locations=[], assessment=dict(effect="privileged_access", severity="high", chain=False,
                                                        reason="claim", replay=rp["id"]))
        with self.assertRaisesRegex(ValueError, "independent"):
            discovery_reviews(self.data, [row], bundle)
        row.pop("assessment")
        row["outcome"] = "unresolved"
        discovery_reviews(self.data, [row], bundle)
        self.assertEqual(bundle["reviews"][0]["outcome"], "unresolved")

    def test_terminal_save_failure_keeps_recovery_live(self):
        real = supervisor.atomic_json

        def fail_terminal(path, value):
            if path.name == "receipt.json" and value["status"] == "completed":
                raise OSError("disk full")
            return real(path, value)

        with patch.object(supervisor, "atomic_json", side_effect=fail_terminal), \
                self.assertRaisesRegex(OSError, "disk full"):
            supervisor.execute(self.data, self.host)
        self.assertTrue(self.pending.exists())
        self.assertFalse(self.host.running)
        cli = program("live-engines")
        with patch.object(cli, "STATE", self.host.state), patch.object(cli, "LOCK", self.lock), \
                patch.object(cli, "Host", return_value=self.host), patch.object(cli, "close_firewall"), \
                patch.object(supervisor, "ROOT", Path(self.data["harness_root"])):
            self.assertEqual(cli.recover(True), 0)
        self.assertFalse(self.pending.exists())
        receipts, rows = supervisor.private_records(self.data, self.host.state)
        self.assertEqual([r["status"] for r in receipts], ["cancelled", "not_started"])
        self.assertFalse(rows)
        self.assertTrue(list(self.host.state.rglob("uncommitted-*.json")))
        self.assertEqual(self.host.events.count(("artex", "start")), 1)

    def test_failed_cleanup_survives_lease_release(self):
        self.host.cleanup_error = "artex"
        clock = Clock()
        with patch.object(supervisor, "process_start", return_value="fixture"), \
                supervisor.ownership(self.data, self.host.state, self.lock):
            supervisor.execute(self.data, self.host, monotonic=clock.monotonic, wall_time=clock.wall, sleep=clock.sleep)
        self.assertNotIn(("antifox", "start"), self.host.events)
        self.assertFalse((self.host.state / "current-run.json").exists())
        self.assertTrue(self.pending.is_file())
        with self.assertRaises(RuntimeError):
            with supervisor.ownership(self.data, self.host.state, self.lock):
                self.fail("unresolved cleanup was overwritten")
        self.host.cleanup_error = None
        cli = program("live-engines")
        with patch.object(cli, "STATE", self.host.state), patch.object(cli, "LOCK", self.lock), \
                patch.object(cli, "Host", return_value=self.host), patch.object(cli, "close_firewall") as deny, \
                patch.object(supervisor, "ROOT", Path(self.data["harness_root"])), \
                patch("signal.signal"):
            self.assertEqual(cli.recover(True), 0)
            self.assertFalse(self.pending.exists())
            self.assertFalse(self.host.running)
            self.assertTrue(deny.called)
            before = list(self.host.events)
            self.assertEqual(cli.recover(True), 0)
            self.assertEqual(self.host.events, before)
            receipts, _ = supervisor.private_records(self.data, self.host.state)
            self.assertEqual(receipts[0]["status"], "cleanup_failed")
            self.assertEqual(receipts[0]["cleanup"], "complete")

    def test_cancel_between_engines_keeps_first_receipt_and_never_restarts(self):
        clock = Clock()
        def between():
            return ("artex", "cleanup") in self.host.events
        supervisor.execute(self.data, self.host, cancelled=between,
                           monotonic=clock.monotonic, wall_time=clock.wall, sleep=clock.sleep)
        receipts, _ = supervisor.private_records(self.data, self.host.state)
        self.assertEqual(receipts[0]["cleanup"], "complete")
        self.assertEqual(receipts[1]["status"], "not_started")
        self.assertNotIn(("antifox", "start"), self.host.events)
        self.assertFalse(self.pending.exists())

    def test_export_is_optional_but_failed_export_cleanup_blocks_continuation(self):
        from live_bundle import collect_docx
        from live_gaps import dispatch
        bundle = dict(reviews=[dict(observation_id="seen", outcome="reproduced", cases=["case"])],
                      observations=[dict(id="seen", engine="antifox", task_id="8", finding_id="1")],
                      receipts=[], limitations=[])
        collect_docx(self.data, bundle, self.host, cancelled=lambda: True)
        self.assertNotIn(("antifox", "start"), self.host.events)
        client = self.host.clients["antifox"]
        receipt = supervisor.new_receipt(self.data, "antifox", self.host.pins, "fixture-model")
        receipt.update(task_id="8", status="completed", cleanup="complete", finished_at=supervisor.now())
        bundle["receipts"] = [receipt]
        client.native = {"id": "8", "name": "vulnops-" + self.data["run"] + "-antifox", "status": "done"}
        client.export_docx = Mock(side_effect=RuntimeError("test export failure"))
        self.host.cleanup_error = "antifox"
        with self.assertRaisesRegex(RuntimeError, "cleanup failure"):
            collect_docx(self.data, bundle, self.host)
        client.export_docx.assert_called_once()
        self.assertEqual(json.loads(self.pending.read_text())["operation"], "export")
        with self.assertRaisesRegex(RuntimeError, "containment"):
            dispatch(self.data, self.host, follow=True)
        self.host.cleanup_error = None
        supervisor.recover_orphans(self.host)
        self.assertFalse(self.pending.exists())

    def test_wrong_bridge_blocks_probe_before_creation(self):
        with patch.object(live_host, "read_env", return_value={}):
            host = live_host.Host(state=self.host.state)
        row = dict(Id="a"*64, Driver="bridge", Name=live_host.NETWORK, Labels={"com.vulnops.live": "true"},
                   Options={"com.docker.network.bridge.name": "other0",
                            "com.docker.network.bridge.enable_icc": "false"})
        with patch.object(host, "firewall"), patch.object(host, "disk_check"), \
                patch.object(live_host, "command", return_value=subprocess.CompletedProcess([], 0, json.dumps([row]))), \
                patch.object(live_replay, "command", side_effect=AssertionError("unvalidated launch")):
            with self.assertRaisesRegex((ValueError, RuntimeError), "network|bridge"):
                live_replay.scoped_process(self.data, host, ["true"])

    def test_copied_values_cannot_prove_privileged_signin(self):
        key = "audit:synthetic"
        self.data.update(mode="verify", cases=[dict(id=key, title="Administrator sign-in", conditions=["Administrator signs in"])],
                         reviewed_evidence={key: {}})
        row, = complete(self.data)["investigations"]
        record = bind(self.data, self.host.state)
        checks = [dict(case=key, requirement=r["id"], value=r["expected"], evidence="Ordinary reader only")
                  for r in row["requirements"]]
        observation = dict(fresh_session=True, method="browser", control="clean roster", observed="ordinary reader",
                           browser_marker=True, impact="other", checks=checks, state_changes=[])
        replay = dict(id="RP-"+"a"*16, assignment=self.data["run"], limitation="", exit_code=0,
                      result=dict(outcome="reproduced", response_urls=[self.host.endpoint], observation=json.dumps(observation)))
        with self.assertRaises(ValueError):
            review_attempt(record, row, replay, "reproduced")


class ProofPaths(unittest.TestCase):
    """Same browser effect. The producer, affected user and triggering event differ."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, "direct")
        self.host = FakeHost(tmp.name, self.data)
        self.key = "audit:Z-77"
        self.data.update(mode="verify", cases=[dict(id=self.key, title="Stored entry",
                         conditions=["A registrant submits a name. An administrator signs in.",
                                     "Alternatively, a member edits a profile and a reader opens the roster."])],
                         reviewed_evidence={self.key: {}})
        self.plan = complete(self.data)
        self.row, = self.plan["investigations"]
        self.row["common"] = [r for r in self.row["common"] if r not in {"R4", "R5"}]
        self.row["paths"] = [
            dict(id="register", sources=["case/conditions/0"], actor="registrant",
                 authority="administrator", event="signs in", requires=["R4"]),
            dict(id="profile", sources=["case/conditions/1"], actor="member",
                 authority="reader", event="opens the roster", requires=["R5"])]
        self.plan_path = Path(self.data["workspace"]) / "investigation-plan.json"
        put(self.plan_path, self.plan)
        self.history = bind(self.data, self.host.state)
        self.records = {}

    def record(self, branch=0, *, negative=False, changes=None, extra=()):
        rid = "RP-" + str(len(self.records) + 1) * 16
        path = self.row["paths"][branch]
        facts = [dict(case=self.key, requirement=r["id"], value=r["expected"], evidence="Synthetic observation")
                 for r in self.row["requirements"]
                 if r["id"] in self.row["common"] + path["requires"] + list(extra)]
        if negative:
            facts[-1]["value"] = "denied"
        evidence = dict(method="browser", fresh_session=True, observed="inert" if negative else "rendered",
                        control="clean", state_changes=[], browser_marker=not negative, effective_control=True,
                        session="observation", path=path["id"], checks=facts, impact="other")
        event = dict(fresh_session=True, run=self.data["run"], assignment=self.data["run"], replay=rid, cases=[self.key],
                     url=self.host.endpoint, session="observation", control_session="control", state="measured state",
                     identity=dict(session="observation", authority=path["authority"], url=self.host.endpoint),
                     measurements=[{k: c[k] for k in ("case", "requirement", "value")} for c in facts],
                     actor=path["actor"], authority=path["authority"], event=path["event"], method="browser",
                     control="clean", observed=evidence["observed"], state_changes=[], impact="other",
                     browser_marker=not negative, effective_control=True)
        event.update(changes or {})
        replay = dict(id=rid, assignment=self.data["run"], run=self.data["run"], witness=event, limitation="", exit_code=0,
                      result=dict(outcome="contradicted" if negative else "reproduced", response_urls=[self.host.endpoint],
                                  observation=json.dumps(evidence)))
        self.records[rid] = replay
        return rid

    def assess(self, outcome, *ids):
        from live_proof import reconcile
        result = dict(outcome=outcome, cases=[self.key], replays=list(ids), observation="synthetic result")
        if outcome == "reproduced":
            result["assessment"] = dict(replay=ids[0], effect="other")
        if outcome == "unresolved":
            result["disposition"] = "inconclusive"
        bundle = dict(history=self.history, replays=self.records, case_replays=[result])
        reconcile(self.data, [result], bundle)
        return bundle

    def test_explicit_alternative_never_proves_the_administrator_branch(self):
        result = self.assess("reproduced", self.record(1))
        status = {r["requirement"]: r["status"] for r in result["verification_coverage"]}
        self.assertEqual(status["R4"], "untested")
        self.assertEqual(status["R5"], "proven")
        self.assertEqual(result["proofs"][0]["missing"], [])
        self.assertEqual(result["proofs"][0]["untested_paths"], ["register"])
        with self.assertRaisesRegex(ValueError, "another path"):
            self.assess("reproduced", self.record(1, extra=["R4"]))

    def test_weaker_role_wrong_event_and_stale_observations(self):
        good = self.assess("reproduced", self.record())
        self.assertEqual(good["proofs"][0]["paths"], ["register"])
        for field, value in (("actor", "member"), ("authority", "reader"), ("event", "opens the roster"),
                             ("session", "stale"), ("control_session", "observation"), ("run", "foreign"),
                             ("assignment", "other"), ("state", "changed population"), ("replay", "other"),
                             ("url", "https://other.invalid"), ("cases", ["other"]), ("browser_marker", False),
                             ("measurements", []), ("identity", dict(session="stale", authority="administrator",
                                                                      url=self.host.endpoint))):
            with self.subTest(field=field):
                rid = self.record(changes={field: value})
                with self.assertRaises(ValueError):
                    self.assess("reproduced", rid)
                result = self.assess("unresolved", rid)
                self.assertEqual(result["proofs"][0]["gaps"][0]["replay"], rid)
                self.assertFalse(any(r["status"] == "proven" for r in result["verification_coverage"]))

    def test_negative_requires_each_branch(self):
        one = self.record(negative=True)
        with self.assertRaisesRegex(ValueError, "every source alternative"):
            self.assess("contradicted", one)
        proof, = self.assess("contradicted", one, self.record(1, negative=True))["proofs"]
        self.assertEqual(proof["untested_paths"], [])

    def test_no_credit_for_malformed_attempt_and_changed_retry_population(self):
        first = self.record()
        self.records[first]["result"]["observation"] = "not a structured event"
        retry = self.record(changes={"state": "population modified by prior attempt"})
        with self.assertRaises(ValueError):
            self.assess("reproduced", first, retry)
        bundle = self.assess("unresolved", first, retry)
        self.assertEqual([x["replay"] for x in bundle["proofs"][0]["gaps"]], [first, retry])
        self.assertFalse(any(x["status"] == "proven" for x in bundle["verification_coverage"]))

    def test_title_and_fragments_from_different_paths_cannot_create_an_alternative(self):
        from live_investigation import check_paths
        self.row["paths"][0].update(authority="reader", sources=["case/conditions/0", "case/conditions/1"])
        with self.assertRaisesRegex(ValueError, "source evidence"):
            check_paths(self.data, self.row)
        self.data["cases"][0]["title"] = "A registrant signs in as a reader"
        self.row["paths"][0]["sources"] = ["case/title"]
        with self.assertRaises(ValueError):
            check_paths(self.data, self.row)

    def test_cannot_invent_an_alternative_or_downgrade(self):
        from live_investigation import reviewed_plan
        for change in (dict(authority="operator"), dict(sources=["case/conditions/0"]), dict(requires=[])):
            path = self.row["paths"][1]
            with patch.dict(path, change):
                put(self.plan_path, self.plan)
                with self.assertRaises(ValueError):
                    reviewed_plan(self.data)
        put(self.plan_path, self.plan)
        for version in (0, 1, None, 3, True):
            with self.assertRaises(ValueError):
                reviewed_plan(dict(self.data, investigation_version=version))


class HostValidation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        with patch.object(live_host, "read_env", return_value={}):
            self.host = live_host.Host(state=self.state)
        self.net = dict(Id="a"*64, Driver="bridge", Name=live_host.NETWORK, Labels={"com.vulnops.live": "true"},
                        Options={"com.docker.network.bridge.name": "vnlive0",
                                 "com.docker.network.bridge.enable_icc": "false"}, Containers={"c"*64: {}})
        self.info = dict(Id="c"*64, State={"Running": True},
                         NetworkSettings={"Networks": {live_host.NETWORK: {"NetworkID": self.net["Id"]}}})

    @patch.object(Path, "is_dir", return_value=True)
    def test_replacement_and_foreign_attachment(self, _):
        reply = subprocess.CompletedProcess([], 0, json.dumps([self.net]))
        with patch.object(live_host, "command", return_value=reply) as command:
            self.host.verify_attachment(self.info)
            for change in ({"Driver": "host"}, {"Id": "b"*64}, {"Labels": {}}, {"Options": {}}, {"Containers": {}}):
                reply.stdout = json.dumps([dict(self.net, **change)])
                with self.assertRaises(RuntimeError):
                    self.host.verify_attachment(self.info)
            reply.stdout = json.dumps([self.net])
            self.info["NetworkSettings"]["Networks"]["foreign"] = {}
            with self.assertRaises(RuntimeError):
                self.host.verify_attachment(self.info)
            command.side_effect = RuntimeError("Docker unavailable")
            with self.assertRaises(RuntimeError):
                self.host.verify_network()
            self.assertTrue(all(c.args[0][:3] == ["docker", "network", "inspect"] for c in command.call_args_list))

    def test_deny_transaction_does_not_depend_on_inspection(self):
        with patch.object(live_host, "command") as command:
            live_host.close_firewall()
            self.host.firewall()
        self.assertEqual(len(command.call_args_list), 4)
        for args, kwargs in command.call_args_list:
            self.assertNotIn("list", args[0])
            self.assertTrue(kwargs["data"].startswith("add table inet vulnops_live\ndelete table inet vulnops_live\n"))

    def test_idle_task_check_rejects_malformed_pause(self):
        for flag in (True, False, "false", None):
            with self.assertRaises(RuntimeError):
                live_host.verify_idle_tasks([dict(name="foreign", id="3", status="running", paused=flag)])
        live_host.verify_idle_tasks([dict(name="completed", id="3", status="done", paused=False)])

    def test_private_network_must_be_isolated_and_exclusive(self):
        self.host.network_id = self.net["Id"]
        for engine in ("artex", "antifox"):
            private = live_host.PROJECT + "_" + engine + "-private"
            network = self.info["NetworkSettings"]["Networks"] = {
                live_host.NETWORK: {"NetworkID": self.net["Id"]}, private: {"NetworkID": "b" * 64}}
            ids = {n: [str(i) * 64] for i, n in enumerate(self.host.dependencies(engine), 1)}
            members = {cid: {} for cid in [self.info["Id"], *(val[0] for val in ids.values())]}
            internal = dict(Name=private, Id=network[private]["NetworkID"], Driver="bridge", Internal=True,
                            Labels={"com.docker.compose.project": live_host.PROJECT}, Containers=members,
                            Options=live_host.compose_document()["networks"][engine + "-private"]["driver_opts"])
            with patch.object(self.host, "service_ids", side_effect=lambda n: ids[n]), \
                    patch.object(self.host, "verify_network", return_value=self.net), patch.object(live_host, "command") as inspect:
                inspect.return_value.stdout = json.dumps([internal])
                self.host.verify_attachment(self.info, engine=engine)
                if engine == "artex":
                    self.net["Containers"]["foreign"] = {}
                    with patch.object(self.host, "worker_inventory", return_value=([], [])), \
                            self.assertRaisesRegex(RuntimeError, "unknown container"):
                        self.host.verify_attachment(self.info, engine=engine, allow_workers=True)
                    del self.net["Containers"]["foreign"]
                for drift in (dict(Options={}), dict(Containers=dict(members, foreign={})),
                              dict(Containers={}), dict(IPAM=dict(Config=[dict(Gateway="192.0.2.1")]))):
                    inspect.return_value.stdout = json.dumps([dict(internal, **drift)])
                    with self.assertRaises(RuntimeError):
                        self.host.verify_attachment(self.info, engine=engine)

    def test_recovery_closes_access_even_when_credentials_are_unavailable(self):
        import live_cleanup
        record = live_cleanup.begin(self.host, dict(run="fixture"), "engine", engine="artex")
        cli = program("live-engines")
        with patch.object(cli, "STATE", self.state), patch.object(cli, "LOCK", self.state / "lock"), \
                patch.object(cli, "Host", side_effect=ValueError("no credentials")), patch.object(cli, "close_firewall") as deny:
            with self.assertRaisesRegex(ValueError, "credentials"):
                cli.recover(True)
            deny.assert_called_once()
            self.assertEqual(record, live_cleanup.pending(self.state))
            self.assertEqual((self.state / live_cleanup.PENDING).stat().st_mode & 0o777, 0o600)

    def test_inspection_failure_is_not_absence_and_never_deletes_by_name(self):
        import live_cleanup
        guard = live_cleanup.begin(self.host, dict(run="abc"), "probe", probe="vulnops-live-probe-"+"d"*16)
        with patch.object(live_host, "command", side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):
                self.host.remove_probe(guard)
        info = dict(Id="c"*64, Name="/"+guard["probe"], Config={"Labels": {"com.vulnops.live.run": "other"}})
        with patch.object(live_host, "command", side_effect=[Mock(stdout=info["Id"]), Mock(stdout=json.dumps([info]))]) as cmd:
            with self.assertRaisesRegex(RuntimeError, "owner"):
                self.host.remove_probe(guard)
            self.assertEqual(cmd.call_count, 2)
        self.assertEqual(guard, live_cleanup.pending(self.state))

    def test_persistence_failure_prevents_launch(self):
        data = make_data(self.state)
        host = FakeHost(self.state, data)
        with patch("live_cleanup.persist", side_effect=OSError("disk full")):
            supervisor.execute(data, host)
        self.assertFalse(any(e[1] == "start" for e in host.events))

    def test_no_foreign_worker_or_network_removal_by_name_prefix(self):
        import live_cleanup
        guard = live_cleanup.begin(self.host, dict(run="fixture"), "engine", engine="artex")
        name = live_host.PREFIX + "other-1"
        old = dict(Id="b"*64, NetworkSettings={"Networks": {name: {}}}, Mounts=[])
        with patch.object(live_host, "command", side_effect=[Mock(stdout=old["Id"]), Mock(stdout=json.dumps([old])),
                                                             Mock(stdout=name)]) as cmd:
            self.host.remove_workers()
            self.assertFalse(any("rm" in c.args[0] for c in cmd.call_args_list))
        self.assertIn(guard["id"], self.host.worker_prefix())

    def test_new_launch_barred_when_bridge_has_an_unknown_member(self):
        with patch.object(self.host, "verify_network", return_value=self.net), patch.object(self.host, "compose") as compose, \
                patch.object(live_host, "command") as command:
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                self.host.start("antifox")
            with self.assertRaisesRegex(RuntimeError, "owned probe"):
                self.host.firewall(provider=True)
            compose.assert_not_called()
            command.assert_not_called()
