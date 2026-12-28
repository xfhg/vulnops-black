"""Offline contract tests for the pinned Strix CLI and per-scan Docker boundary."""
from contextlib import nullcontext
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from live_contract import compile_scope, digest, locks
from live_host import Host, NETWORK, close_firewall, nft_rules
import live_strix as sx
from live_strix_docker import Handler, LABEL, sandbox, sandbox_hosts

RUN = "20261222T145900Z-a123456789ab"
URL = "https://shop.example/login"
PIN = locks()["strix"]
SCOPE = compile_scope({"application": "lab",
                       "targets": [{"host": "shop.example", "protocol": "tcp", "ports": [443, 8080]}],
                       "exclusions": [{"cidr": "192.0.2.1/32", "protocol": "tcp", "ports": [8080]}]},
                      resolver=lambda _: ["192.0.2.1"])


class StrixBoundary(unittest.TestCase):
    def test_create_rebuilds_host_config_and_excludes_secrets(self):
        spec = {"Image": PIN["image"], "Cmd": ["tail", "-f", "/dev/null"], "Env": ["LLM_API_KEY=private"],
                "Labels": {"strix-run-id": RUN}, "HostConfig": {"NetworkMode": NETWORK, "PidMode": "host",
                "CapAdd": ["NET_RAW", "NET_ADMIN"]}, "NetworkingConfig": {"EndpointsConfig": {"bridge": {}}}}
        hosts = sandbox_hosts(SCOPE, [{"url": URL}])
        created = sandbox(spec, PIN["image"], NETWORK, RUN, hosts)
        self.assertNotIn("LLM_API_KEY", json.dumps(created))
        self.assertIn("http_proxy=http://127.0.0.1:48080", created["Env"])
        for cfg in ({NETWORK: {}}, {"EndpointsConfig": {NETWORK: {}}}):
            self.assertEqual(sandbox(dict(spec, NetworkingConfig=cfg), PIN["image"], NETWORK, RUN, hosts), created)
        self.assertNotIn("NetworkingConfig", created)
        self.assertEqual(created["Labels"][LABEL], RUN)
        self.assertEqual(created["HostConfig"], {"NetworkMode": NETWORK, "Dns": ["127.0.0.1"],
                         "ExtraHosts": ["shop.example:192.0.2.1"], "CapAdd": ["NET_RAW", "NET_ADMIN"]})
        for option in ({"NetworkMode": "host"}, {"Privileged": True}, {"CapAdd": ["SYS_ADMIN"]},
                       {"Binds": ["/:/host"]}, {"Mounts": [{}]}, {"PortBindings": {"80": []}}):
            with self.subTest(option=option), self.assertRaises(ValueError):
                sandbox(dict(spec, HostConfig={**spec["HostConfig"], **option}), PIN["image"], NETWORK, RUN, hosts)

    def test_legacy_cidr_only_pins_admitted_endpoints(self):
        scope = compile_scope({"application": "lab",
                               "targets": [{"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]}],
                               "exclusions": [{"cidr": "192.0.2.3/32", "protocol": "tcp", "ports": [443]}]})
        addresses = {"shop.example": "192.0.2.1", "denied.example": "192.0.2.3", "outside.example": "203.0.113.1"}
        endpoints = [{"url": u} for u in ("https://Shop.Example./", "https://denied.example/", "https://outside.example/",
                                           "http://wrong-port.example/", "https://192.0.2.1/")]
        with patch("socket.getaddrinfo", side_effect=lambda host, *_args, **_kw: [(0, 0, 0, "", (addresses[host], 0))]):
            from live_contract import scope_endpoints
            scope_endpoints(scope, endpoints)
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            self.assertEqual(sandbox_hosts(scope, endpoints), ["shop.example:192.0.2.1"])

    def test_docker_endpoint_denies_foreign_ids_privileged_exec_and_tunnels(self):
        handler = object.__new__(Handler)
        handler.server = SimpleNamespace(containers={"a" * 64}, execs=set(), image=PIN["image"])
        for method, path, body in [("GET", "/containers/json", b""),
                                   ("POST", "/containers/" + "b" * 64 + "/exec", b"{}"),
                                   ("POST", "/exec/" + "b" * 64 + "/start", b"{}"),
                                   ("POST", "/containers/" + "a" * 64 + "/exec", b'{"Privileged":true}'),
                                   ("GET", "/containers/" + "a" * 64 + "/json", b"")]:
            handler.path, handler.command = "/v1.51" + path, method
            handler.headers = {"Content-Length": str(len(body)), "Upgrade": "tcp"}
            handler.rfile = io.BytesIO(body)
            with self.subTest(path=path), self.assertRaises(ValueError):
                handler.forward()

    def test_only_created_sandbox_ids_can_issue_execs(self):
        handler = object.__new__(Handler)
        handler.server = SimpleNamespace(containers=set(), execs=set(), image=PIN["image"], run=RUN,
                                         hosts=[], network=NETWORK, closing=False, creation=nullcontext(),
                                         host=Mock(), exec_owners={})
        handler.server.host.verify_network.return_value = {"Id": "c" * 64, "Containers": {}}
        handler.connection = Mock()
        handler.command = "POST"
        spec = {"Image": PIN["image"], "Cmd": ["tail", "-f", "/dev/null"], "Labels": {"strix-run-id": RUN},
                "HostConfig": {"NetworkMode": NETWORK}}
        for path, data, identity in [("/containers/create", spec, "a" * 64),
                                     ("/containers/" + "a" * 64 + "/exec", {"Cmd": ["id"]}, "b" * 64)]:
            payload = json.dumps(data).encode()
            handler.path = "/v1.51" + path
            handler.headers = {"Content-Length": str(len(payload))}
            handler.rfile = io.BytesIO(payload)
            with patch("live_strix_docker.socket.socket") as socket:
                peer = socket.return_value.__enter__.return_value
                peer.recv.side_effect = [b'HTTP/1.1 201 Created\r\n\r\n{"Id":"' + identity.encode() + b'"}', b'']
                handler.forward()
        self.assertEqual(handler.server.containers, {"a" * 64})
        self.assertEqual(handler.server.execs, {"b" * 64})
        handler.server.host.verify_sandbox.assert_called_once_with("a" * 64, RUN)
        handler.server.host.verify_network.return_value["Containers"] = {"f" * 64: {}}
        handler.server.host.verify_sandbox.side_effect = RuntimeError("foreign attachment")
        for method, route, payload in (("POST", "/containers/create", json.dumps(spec).encode()),
                                       ("POST", "/containers/" + "a" * 64 + "/start", b""),
                                       ("PUT", "/containers/" + "a" * 64 + "/archive", b"tar")):
            handler.command, handler.path = method, route
            handler.headers = {"Content-Length": str(len(payload))}
            handler.rfile = io.BytesIO(payload)
            with patch("live_strix_docker.socket.socket") as socket, self.assertRaises((ValueError, RuntimeError)):
                handler.forward()
            socket.return_value.__enter__.return_value.sendall.assert_not_called()

    def test_gateway_only_for_controller_and_exclusion_first(self):
        api = {"networks": ["172.18.0.1/32"], "protocol": "tcp", "ports": [[8888, 8888]]}
        bridge, controller = nft_rules(SCOPE, controller=[api]).split("chain output")
        self.assertNotIn("8888", bridge)
        self.assertLess(bridge.index("8080 } counter drop"), bridge.index("443, 8080 } counter accept"))
        self.assertNotIn("192.0.2.1", controller)
        self.assertIn(f"meta skuid {sx.UID} ip daddr {{ 172.18.0.1/32 }} tcp dport {{ 8888 }} counter accept", controller)
        self.assertIn(f"meta skuid {sx.UID} counter reject", controller)
        self.assertNotIn("skuid !=", controller)
        self.assertNotIn("chain output", nft_rules())

    def test_invalid_archive_cannot_replace_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "bad").write_bytes(b"fixture")
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                sx.install(state, PIN, archive=state / "bad")
            with self.assertRaisesRegex(RuntimeError, "archive"):
                sx.install(state, PIN, offline=True)


class StrixExecution(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name).resolve()
        self.host = SimpleNamespace(state=self.state, pins={"strix": PIN}, values={"LIVE_LLM_API_KEY": "fixture-key"},
                                    verify_network=Mock())
        self.client = sx.Strix(self.host)
        self.client.active = {"run": RUN, "targets": [URL], "model": "fake", "instruction": digest("check")}
        self.client.work = self.state / "task"
        self.client.command = Mock(return_value=SimpleNamespace(stdout="", returncode=1))
        self.client.process = Mock()
        self.client.process.poll.return_value = 2
        self.client.marker.write_text("{}")
        self.root = self.client.work / "data/strix_runs/scan"
        self.root.mkdir(parents=True)
        self.row = dict(run_id="scan", run_name="scan", non_interactive=True, user_instruction="check",
                        targets_info=[{"original": URL}], status="completed", end_time="2026-12-22",
                        llm_usage=dict(requests=4, input_tokens=100, output_tokens=12, total_tokens=112,
                                       input_tokens_details=[{"cached_tokens": 70}]))
        self.write("run.json", self.row)
        self.write("vulnerabilities.json", [dict(id="vuln-0001", title="Example", severity="high",
                   target=URL, endpoint="/profile?token=private", description="fixture-key",
                   poc_script_code="RAW", technical_analysis="Authorization: Bearer another-secret")])
        (self.root / "penetration_test_report.md").write_text("Private final report")

    def write(self, name, data):
        (self.root / name).write_text(json.dumps(data))

    def test_exit_two_with_findings_and_usage(self):
        self.assertEqual(self.client.task(RUN)["status"], "completed")
        row, = self.client.collect(RUN)
        self.assertEqual(row["id"], "strix:" + RUN + ":vuln-0001")
        self.assertEqual(row["urls"], ["https://shop.example/profile"])
        for secret in ("another-secret", "fixture-key", "private", "RAW"):
            self.assertNotIn(secret, json.dumps(row))
        self.assertEqual(self.client.usage(RUN)["cache_read_tokens"], 70)
        self.assertEqual(self.client.usage(RUN)["calls"], 4)

    def test_inline_cookie_headers_stay_private(self):
        self.write("vulnerabilities.json", [dict(id="vuln-0001", title="Example", target=URL,
                   technical_analysis="curl -H 'Cookie: sid=opaque1; other=opaque2' https://shop.example/",
                   poc_description='The response included SET-Cookie: session=opaque3; HttpOnly',
                   impact="curl -HCookie:sid=opaque4 https://shop.example/")])
        row, = self.client.collect(RUN)
        self.assertNotIn("opaque", json.dumps(row))
        self.assertEqual(row["engine_observation"], "<redacted>")
        self.assertEqual(row["reproduction"]["steps"][0]["proves"], "<redacted>")

    def test_native_coverage_is_not_a_case_count(self):
        self.write("coverage.json", dict(run_id="scan", summary=dict(findings_filed=1, gaps=5),
            completeness=dict(complete=True), gaps=[{"kind": k} for k in (
                "needs_follow_up", "agent_recorded_no_coverage", "agent_recorded_no_coverage",
                "unrecorded_risk_class", "unknown",)]))
        self.assertEqual(self.client.task(RUN)["status"], "completed")
        self.assertEqual(self.client.native_coverage, dict(needs_follow_up=1, agent_recorded_no_coverage=2,
                                                           unrecorded_risk_class=1, other=1))
        self.assertFalse(self.client.limitations)
        self.assertEqual(len(self.client.native_diagnostics), 5)
        self.assertEqual(self.client.native_diagnostics[0]["kind"], "needs_follow_up")
        self.assertEqual(self.client.observation(RUN, {"id": "vuln-0001", "target": URL,
                                                        "title": "Sample", "cvss": 0.0})["cvss"], 0)

    def test_bad_records_do_not_discard_other_findings_or_disclose_errors(self):
        good = dict(id="vuln-0001", title="Example", target=URL)
        self.write("vulnerabilities.json", [good, dict(good, id="vuln-0002", endpoint="https://[private"),
                   {}, None, dict(good, id="vuln-0003"), dict(good, id="vuln-0004")])
        self.assertEqual(self.client.task(RUN)["status"], "completed")
        self.client.limitations.clear()
        publish = sx.checked_publication

        def selective_publish(row, *args):
            if row["finding_id"] == "vuln-0003":
                raise ValueError("private evidence")
            return publish(row, *args)

        with patch.object(sx, "checked_publication", side_effect=selective_publish):
            rows = self.client.collect(RUN)
        self.assertEqual([r["finding_id"] for r in rows], ["vuln-0001", "vuln-0004"])
        self.assertEqual(self.client.limitations,
                         [f"Strix finding record {i} could not be published." for i in range(2, 6)])

    def test_duplicate_identity_and_wrong_run_still_fail_collection(self):
        self.write("vulnerabilities.json", [{"id": "vuln-0001"}] * 2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.client.collect(RUN)
        self.write("vulnerabilities.json", [])
        self.write("run.json", dict(self.row, run_id="foreign"))
        with self.assertRaisesRegex(ValueError, "did not match"):
            self.client.collect(RUN)

    def test_cannot_credit_partial_or_substituted_results(self):
        self.write("coverage.json", dict(run_id="scan", summary=dict(findings_filed=1, gaps=2),
                                         completeness=dict(complete=False)))
        self.assertEqual(self.client.task(RUN)["status"], "failed")
        self.assertEqual(self.client.native_coverage["other"], 2)
        for override in (dict(targets_info=[]), dict(run_id="other"), dict(status="interrupted"),
                         dict(end_time=None), dict(user_instruction="different scope")):
            self.write("run.json", {**self.row, **override})
            with self.assertRaises(ValueError):
                self.client.task(RUN)
        with self.assertRaises(ValueError):
            self.client.collect("other")

    def test_missing_index_or_symlink(self):
        path = self.root / "vulnerabilities.json"
        path.unlink()
        with self.assertRaises(ValueError):
            self.client.task(RUN)
        self.client.process.poll.return_value = 0
        self.assertEqual(self.client.task(RUN)["status"], "completed")
        path.symlink_to(self.root / "run.json")
        with self.assertRaises(ValueError):
            self.client.task(RUN)

    def test_cancellation_cleanup_keeps_private_results_only(self):
        self.client.process.poll.return_value = None
        self.client.process.wait.side_effect = [subprocess.TimeoutExpired("test", 10), 0]
        self.client.command.side_effect = [SimpleNamespace(returncode=1), *(SimpleNamespace(stdout=s) for s in ("sandbox", "", ""))]
        with patch("os.killpg") as kill:
            self.client.close()
            self.assertEqual(kill.call_count, 2)
        self.assertFalse(self.client.marker.exists())
        self.assertFalse(self.client.work.exists())
        self.assertTrue((self.state / "runs" / RUN / "strix/native/data/strix_runs/scan/run.json").is_file())
        self.assertIn("label=" + LABEL + "=" + RUN, self.client.command.call_args_list[1].args[0])
        self.assertEqual(self.client.command.call_args_list[2].args[0], ["docker", "rm", "-f", "-v", "sandbox"])

    def test_strix_pid_or_inspection_failure_retains_the_marker(self):
        self.client.process = None
        for code in (0, 2):
            self.client.command.return_value = SimpleNamespace(returncode=code)
            with self.assertRaisesRegex(RuntimeError, "shutdown"):
                self.client.close()
            self.assertTrue(self.client.marker.exists())

    def test_keep_uid_deny_until_cleanup_even_without_recorded_task(self):
        host = Host.__new__(Host)
        host.verify_network, host.active_engine = Mock(return_value={"Containers": {}}), "strix"
        host.state, host.strix = self.state, self.client
        host.protected_networks = lambda: []
        self.client.permissions = [{"networks": ["172.18.0.1/32"], "protocol": "tcp", "ports": [[8888, 8888]]}]
        with patch("live_host.command") as cmd:
            host.firewall(SCOPE, provider=True)
            host.cleanup("strix", self.client, task_id=None)
        opened, closing, closed = [item.kwargs["data"] for item in cmd.call_args_list if item.args[0][:2] == ["nft", "-f"]]
        self.assertIn("8888", opened)
        self.assertNotIn("8888", closing)
        self.assertIn(f"meta skuid {sx.UID} counter reject", closing)
        self.assertNotIn("chain output", closed)
        self.assertFalse(host.is_running("strix"))

    def test_emergency_close_keeps_active_controller_blocked(self):
        with patch("live_host.STATE", self.state), patch("live_host.command") as cmd:
            close_firewall()
            rules = cmd.call_args.kwargs["data"]
            self.assertIn(f"meta skuid {sx.UID} counter reject", rules)
            self.assertNotIn("counter accept", rules)
            self.client.marker.unlink()
            close_firewall()
            self.assertNotIn("chain output", cmd.call_args.kwargs["data"])

    def test_interrupted_run_loses_no_cleanup_when_scratch_is_missing(self):
        self.client.marker.write_text(json.dumps({"work": "/var/tmp/vulnops-strix-missing-fixture", "run": RUN}))
        recovered = sx.Strix(self.host)
        self.assertEqual(recovered.tasks()[0]["status"], "cancelled")
        with self.assertRaises(RuntimeError):
            recovered.configure({})
        with patch.object(Path, "exists", return_value=False), patch.object(recovered, "command") as cmd:
            cmd.return_value.stdout = ""
            cmd.return_value.returncode = 1
            recovered.close()
            self.assertIn("label=" + LABEL + "=" + RUN, cmd.call_args.args[0])
        self.assertFalse(self.client.marker.exists())

    def test_cli_has_only_ephemeral_credentials_and_no_budget_overrides(self):
        self.client.active = None
        self.client.gateway = dict(self.host.values, LIVE_LLM_BASE_URL="http://172.18.0.1:8888/v1", LIVE_LLM_MODEL="fake")
        self.client.hosts = "127.0.0.1 localhost"
        data = dict(scope=SCOPE, endpoints=[{"url": URL}], run=RUN, application="lab", mode="verify",
                    live_config={"timeout_seconds": 0}, cases=[{"title": "specific case"}])
        work = self.state / "scratch"
        work.mkdir()
        with patch.object(sx, "extract"), patch.object(sx, "endpoint", return_value=nullcontext()) as proxy, \
                patch("tempfile.mkdtemp", return_value=work), patch("os.chown"), patch("subprocess.Popen") as popen:
            self.assertEqual(self.client.create(data, None), RUN)
        args, env = popen.call_args.args[0], popen.call_args.kwargs["env"]
        self.assertEqual(proxy.call_args.args[-1], ["shop.example:192.0.2.1"])
        self.assertIn("specific case", (work / "instructions").read_text())
        self.assertEqual(args[-2:], ["--target", URL])
        self.assertIn("--bounding-set=-all", args)
        self.assertNotIn("fixture-key", str(args))
        self.assertNotIn("/var/run/docker.sock", str(args))
        self.assertEqual(env["STRIX_LLM"], "openai/fake")
        self.assertFalse(any("TIMEOUT" in key or "BUDGET" in key for key in env))


if __name__ == "__main__":
    unittest.main()
