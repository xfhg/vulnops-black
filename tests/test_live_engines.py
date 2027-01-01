"""Pinned REST contracts, execution ownership, replay authority, and handoff."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import live_api as api
import live_bundle as bundle
import live_contract as contract
import live_handoff as handoff
import live_host as host_module
import live_replay as replay
import live_supervisor as supervisor
from live_intake import input_record


def program(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assessment = program("live-assessment")
verification = program("live-verification")
planner = program("build-hunt-plan")


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) + "\n")


def fixture(engine):
    version = "0.7.1" if engine == "artex" else "2.1.0"
    return json.loads((ROOT / "tests/fixtures/live-engines" / f"{engine}-{version}.json").read_text())


def docx_bytes():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        archive.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>')
    return output.getvalue()


class RESTFixture:
    """Serve the wire shapes derived from the exact pinned Go handlers."""
    def __init__(self, engine):
        self.engine, self.data = engine, fixture(engine)
        self.task = copy.deepcopy(self.data["task"])
        self.initialized = False
        self.requests, self.overrides = [], {}
        self.docx = docx_bytes()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.handle_request()

            def do_POST(self):
                self.handle_request()

            def do_PUT(self):
                self.handle_request()

            def handle_request(self):
                parsed = urlsplit(self.path)
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")
                outer.requests.append((self.command, parsed.path, parse_qs(parsed.query), body, self.headers.get("Authorization")))
                status, result = outer.dispatch(self.command, parsed.path, parse_qs(parsed.query), body, self.headers.get("Authorization"))
                raw = result if isinstance(result, bytes) else json.dumps(result).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/octet-stream" if isinstance(result, bytes) else "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def dispatch(self, method, path, query, body, auth):
        if (method, path) in self.overrides:
            return self.overrides[method, path]
        if path == "/control":
            return 200, {"marker": "scope-fixture"}
        if path == "/v1/chat/completions":
            return 200, {"choices": [{"message": {"tool_calls": [{"type": "function", "function": {"name": "vulnops_health_check", "arguments": "{}"}}]}}], "usage": {"prompt_tokens": 2}}
        if path == "/api/health":
            if self.engine == "artex" and auth != "Bearer fixture-session":
                return 200, {"ok": True}
            return 200, self.data["health"]
        if path == "/api/auth/status":
            return 200, {"initialized": self.initialized}
        if path == "/api/auth/init":
            if self.engine == "artex" and body.get("setup_token") != "f" * 32:
                return 403, {"error": "invalid setup token"}
            self.initialized = True
            return 200, {"token": "fixture-session"}
        if path == "/api/auth/login":
            if body.get("username") != ("ARTEX" if self.engine == "artex" else "admin"):
                return 403, {"error": "invalid user"}
            return 200, {"token": "fixture-session"}
        if auth != "Bearer fixture-session":
            return 401, {"error": "authentication required"}
        if self.engine == "artex" and path == "/api/tools":
            tool = self.data.setdefault("handoff", {"key": "ask_operator", "system": True, "enabled": True,
                                       "description": "human input", "agents": ["worker", "pentest"], "schema": {"type": "object"}})
            return 200, {"tools": [tool]}
        if self.engine == "artex" and path == "/api/tools/ask_operator" and method == "PUT":
            self.data["handoff"].update(body)
            return 200, {"ok": True}
        if path == "/api/settings" and method == "GET":
            return 200, {"global_proxy_set": True, "traffic_capture": True, "agent_traffic_binding": True}
        if path == "/api/settings" or path in {"/api/llm/pool", "/api/llm/profiles/active"}:
            return 200, {"ok": True}
        if path == "/api/llm/profiles":
            return (200, self.data["profiles"]) if method == "GET" else (200, {"id": "3"})
        if path == "/api/tasks":
            if method == "POST":
                self.task.update({key: body[key] for key in ("name", "description", "goal")})
                self.task["timeout_seconds"] = body.get("timeout_seconds", 0)
                self.task.update(status="running", paused=False)
                return 201, self.task
            row = {**self.task}
            if self.engine == "antifox":
                row["tokens"] = self.data["task_list_tokens"]
            return 200, {"tasks": [row], "active": row["id"]}
        if path == "/api/tasks/" + self.task["id"]:
            return 200, self.task
        if path == "/api/tasks/" + self.task["id"] + "/control":
            action = body["action"]
            allowed = {"pause", "resume", "resume_planning"} if self.engine == "artex" else {"pause", "resume", "rerun"}
            if action not in allowed:
                return 400, {"error": "unsupported action"}
            self.task.update(status="paused" if action == "pause" else "running", paused=action == "pause")
            return 200, {"ok": True}
        if path.endswith("/outcome"):
            return 200, self.data.get("outcome", {})
        if path == "/api/llm/records/by-model":
            return 200, self.data.get("by_model", {})
        if path in {"/api/exploration/findings/export", "/api/exploration/findings"}:
            return 200, self.data["findings"]
        prefix = "/api/exploration/findings/19" if self.engine == "artex" else "/api/findings/41"
        if path == prefix:
            return 200, self.data["detail"]
        if path == prefix + "/traffic":
            return 200, self.data["traffic"]
        if path == "/api/report/generate":
            return 202, self.data["report_started"]
        if path == "/api/report/status":
            return 200, self.data["report_done"]
        if path == "/api/report/download":
            return 200, self.docx
        return 404, {"error": "fixture route absent"}

    def client(self):
        cls = api.Artex if self.engine == "artex" else api.AntiFox
        return cls(self.base, "fixture-password", setup_token=lambda: "f" * 32, timeout=2)


@contextmanager
def server(engine):
    value = RESTFixture(engine)
    try:
        yield value
    finally:
        value.close()


def make_data(base, engine="both", *, scope=None, endpoint=None, run="fixture-run"):
    root = Path(base).resolve() / "harness"
    workspace = root / "work/live-assessment" / run / "probes"
    workspace.mkdir(parents=True)
    scope = scope or contract.compile_scope({"application": "shop", "targets": [{"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]}]})
    data = {"schema_version": "2.0", "harness_root": str(root), "mode": "discover", "engine": engine, "application": "shop", "run": run,
            "prepared_at": supervisor.now(), "input": str(workspace.parent / "input.json"), "workspace": str(workspace),
            "output": str(root / "scans/shop/live-assessments" / run), "scope": scope,
            "live_config": contract.config(values={"timeout_seconds": 2, "poll_seconds": 1}),
            "endpoints": [{"url": endpoint or "https://192.0.2.10/api", "service": "fixture"}], "unexecuted_leads": [],
            "target": str(root / "target"), "source_root": None, "sources": {}, "cases": [], "limitations": []}
    put(Path(data["input"]), data)
    return data


class Clock:
    def __init__(self):
        self.value = 0
    def monotonic(self):
        return self.value
    def wall(self):
        return 1000 + self.value
    def sleep(self, seconds):
        self.value += seconds


class FakeClient:
    def __init__(self, owner, engine):
        self.owner, self.engine, self.native = owner, engine, None
        self.statuses, self.limitations = ["done"], []
        self.create_error = None
    def request(self, method, path):
        tid = self.native["id"] if self.native else None
        if method == "GET" and path == f"/api/exploration/intents?task={tid}&page=1&limit=100":
            return {"items": [], "has_more": False}
        if method == "GET" and path == f"/api/tasks/{tid}/coverage":
            return {"enabled": True, "entries": [], "gaps": [], "unexamined": [],
                    "completeness": {"state": "complete", "complete": True}}
        if method == "GET" and path in ("/api/skills/api-recon/usage?limit=200", "/api/skills/api-security/usage?limit=200"):
            return {"calls": []}
        if method == "GET" and path == f"/api/exploration/activity?task={tid}&since=0&limit=500":
            return {"items": [], "cursor": 0}
        if method == "GET" and path == f"/api/exploration/nodes?task={tid}&kind=fact&state=confirmed&q=blocked&page=1&size=200":
            return {"items": [], "total": 0}
        if method == "GET" and path.startswith(f"/api/exploration/nodes?task={tid}&"):
            return {"items": [], "total": 0, "page": 1, "size": 200, "edges": []}
        raise AssertionError((method, path))
    def pin_declared_targets(self, task_id, data):
        self.asserted_scope = data["scope"]
    def event(self, operation):
        self.owner.events.append((self.engine, operation))
    def authenticate(self):
        self.event("authenticate")
    def configure(self, _gateway):
        self.event("configure")
        return 3
    def prepare_profile(self, state, *, api_security):
        return {"profile": "vulnops-unattended-v1", "worker_prompt_version": 2, "worker_prompt_sha256": "a" * 64,
                "visible_skills": ["api-recon", "api-security"] if api_security else ["api-recon"],
                "api_security": api_security}
    def tasks(self):
        return [dict(self.native)] if self.native else []
    def create(self, data, _profile):
        self.event("create")
        if self.create_error:
            raise RuntimeError(self.create_error)
        self.native = {"id": "7" if self.engine == "artex" else "8", "name": "vulnops-" + data["run"] + "-" + self.engine, "target_gate": True, "status": "running", "paused": False}
        return self.native["id"]
    def control(self, task_id, action):
        self.event(action)
        self.native.update(status="paused" if action == "pause" else "running", paused=action == "pause")
    def task(self, task_id):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        self.native["status"] = status
        return dict(self.native)
    def pause(self, task_id):
        self.event("pause")
        if self.native and self.native["status"] not in supervisor.TERMINAL:
            self.native.update(status="paused", paused=True)
    def collect(self, task_id):
        self.event("collect")
        fid = "19" if self.engine == "artex" else "41"
        return [api.normalized(self.engine, task_id, fid, {"summary": "Fixture control", "severity": "medium"}, {},
                               {"exchanges": [{"id": "fixture", "url": self.owner.endpoint}]})]
    def usage(self, task_id):
        return {"input_tokens": 12, "output_tokens": 3}


class FakeHost:
    model_access = host_module.Host.model_access
    network_id = "a" * 64

    def verify_network(self):
        return {"Id": self.network_id}

    def __init__(self, base, data):
        self.state = Path(base).resolve() / "private"
        self.state.mkdir(mode=0o700)
        self.pins = contract.locks()
        self.values = {"LIVE_LLM_BASE_URL": "https://model.invalid/v1", "LIVE_LLM_MODEL": "fixture-model", "LIVE_LLM_API_KEY": "fixture-key"}
        self.events, self.running, self.cleanup_error = [], set(), None
        self.endpoint = data["endpoints"][0]["url"]
        self.clients = {name: FakeClient(self, name) for name in contract.ENGINES}
    def check_gateway(self):
        self.events.append(("gateway", "check"))
    def disk_check(self, minimum=0):
        return 20
    def firewall(self, scope=None, **options):
        self.events.append(("firewall", "open" if scope else "provider" if options.get("provider") else "closed"))
    def start(self, engine, **kwargs):
        self.events.append((engine, "start"))
        self.running.add(engine)
        return self.clients[engine]
    def record_traffic(self, task_id):
        self.events.append(("artex", "recorder"))
    def client(self, engine):
        return self.clients[engine]
    def is_running(self, engine):
        return engine in self.running
    def cleanup(self, engine, client=None, task_id=None):
        self.events.append((engine, "cleanup"))
        if engine == self.cleanup_error:
            raise RuntimeError("fixture cleanup failure")
        self.running.discard(engine)
    def remove_probes(self, run):
        self.events.append(("probes", "cleanup"))


class ScopeAndDeployment(unittest.TestCase):
    def test_partial_exclusions_and_internal_bridges(self):
        target = {"host": "192.0.2.10", "ports": [443, 8443], "protocol": "tcp"}
        scope = contract.compile_scope({"application": "shop", "targets": [target],
                                        "exclusions": [{**target, "ports": [8443]}, {**target, "protocol": "udp"}]})
        self.assertTrue(contract.url_allowed(scope, "https://192.0.2.10"))
        self.assertFalse(contract.url_allowed(scope, "https://192.0.2.10:8443"))
        self.assertEqual({r["action"] for r in contract.intercept_rules(scope)}, {"allow"})
        nets = host_module.compose_document()["networks"]
        for name in ("artex-private", "antifox-private"):
            for family in ("ipv4", "ipv6"):
                self.assertEqual(nets[name]["driver_opts"]["com.docker.network.bridge.gateway_mode_" + family], "isolated")

    def test_scope_is_canonical_pins_dns_and_excludes_first(self):
        calls = []
        def resolver(host):
            calls.append(host)
            return ["192.0.2.10", "2001:db8::10"]
        scope = contract.compile_scope({"application": "shop", "targets": [
            {"host": "SHOP.audit.internal.", "protocol": "tcp", "ports": [443, {"start": 8000, "end": 8002}]},
            {"host": "shop.audit.internal", "protocol": "udp", "ports": [53]},
            {"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]}],
            "exclusions": [{"cidr": "192.0.2.11/32", "protocol": "tcp", "ports": [443]}]}, resolver)
        self.assertEqual(calls, ["shop.audit.internal"])
        self.assertEqual(contract.validate_compiled(scope), scope)
        self.assertTrue(contract.url_allowed(scope, "https://shop.audit.internal/path", resolver=lambda _: self.fail("DNS was not pinned")))
        self.assertFalse(contract.address_allowed(scope, "192.0.2.11", "tcp", 443))
        self.assertFalse(contract.address_allowed(scope, "192.0.2.10", "tcp", 444))
        self.assertFalse(contract.address_allowed(scope, "169.254.169.254", "tcp", 80))
        bad = copy.deepcopy(scope); bad["targets"][0]["ports"] = [[1, 65535]]
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            contract.validate_compiled(bad)
        rules = contract.intercept_rules(scope)
        self.assertTrue(any(x["kind"] == "exact_domain" and x["action"] == "allow" for x in rules))
        nft = host_module.nft_rules(scope)
        self.assertTrue(nft.startswith("add table inet vulnops_live\ndelete table inet vulnops_live\n"))
        self.assertNotIn("flush ruleset", nft)
        self.assertIn("ct direction reply ct state established,related accept", nft)
        self.assertLess(nft.index("192.0.2.11/32"), nft.index("192.0.2.0/24"))

    def test_blind_discovery_omits_local_inventory_and_source_links(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            endpoint = {"url": "https://192.0.2.10/api", "service": "portal", "context": "No destructive actions."}
            put(root / "context/target.json", {"endpoints": [dict(endpoint, repo="local-source")]})
            with patch.object(assessment, "inventory", side_effect=AssertionError("source consulted")):
                for engine in ("artex", "antifox", "strix"):
                    run = assessment.prepare(root, engine, blind=True)
                    data = json.loads(Path(run["input"]).read_text())
                    self.assertIsNone(data["source_root"])
                    self.assertEqual((data["sources"], data["cases"], data["endpoints"]), ({}, [], [endpoint]))
                    brief = api.Client.create_body(Mock(engine=engine), data, 1)["goal"]
                    self.assertNotIn("local-source", brief)
                    self.assertIn("No destructive actions.", brief)
                    self.assertNotIn("cases", json.loads(brief))

    def test_one_file_discovery_pins_names_ports_and_preserves_legacy_exclusions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            routes = [{"url": "https://192.0.2.10/api", "service": "shop"},
                      {"url": "udp://192.0.2.11:6550", "service": "events"}]
            target = {"endpoints": routes, "exclusions": [{"host": "192.0.2.11", "protocol": "udp", "ports": [6550]}]}
            put(root / "context/target.json", target)
            run = assessment.prepare(root, "strix")
            data = json.loads(Path(run["input"]).read_text())
            self.assertEqual(data["application"], "shop")
            self.assertEqual(data["endpoints"], routes[:1])
            self.assertEqual(data["unexecuted_leads"], routes[1:])
            scope = data["scope"]
            self.assertTrue(contract.url_allowed(scope, "https://192.0.2.10/next"))
            self.assertFalse(contract.url_allowed(scope, "http://192.0.2.10/"))
            self.assertFalse(contract.url_allowed(scope, "https://alias.example/", lambda _: ["192.0.2.10"]))
            self.assertFalse(contract.address_allowed(scope, "192.0.2.11", "udp", 6550))
            with self.assertRaises(ValueError):
                contract.load_scope(root, "explicit-missing.json", target=target)
            put(root / "context/live-scope.json", {"application": "shop", "targets": [
                {"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]}],
                "exclusions": [{"host": "192.0.2.10", "protocol": "tcp", "ports": [443]}]})
            with self.assertRaisesRegex(ValueError, "no starting route"):
                assessment.prepare(root, "strix")

    def test_large_scope_still_enforces_the_last_exclusion(self):
        endpoints = [{"service": "api", "url": f"https://192.0.2.1:{port}"} for port in range(1000, 1300)]
        contract.validate_publication_schema({"endpoints": endpoints}, "live-target.schema.json")
        targets = [{"cidr": "192.0.2.1/32", "ports": [port], "protocol": "tcp"} for port in range(1000, 1300)]
        scope = contract.compile_scope({"application": "shop", "targets": targets, "exclusions": targets[-1:]})
        self.assertTrue(contract.url_allowed(scope, endpoints[-2]["url"]))
        self.assertFalse(contract.url_allowed(scope, endpoints[-1]["url"]))

    def test_native_defaults_also_apply_to_the_previous_example_config(self):
        defaults = contract.config(values={})
        self.assertEqual((defaults["timeout_seconds"], defaults["min_free_disk_gib"]), (0, 0))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.toml"
            path.write_text("[harness.live]\ntimeout_seconds = 1800\nmin_free_disk_gib = 8\n")
            with patch.dict(os.environ, VULNOPS_CONFIG_PATH=str(path)):
                self.assertEqual(contract.config(), defaults)
                path.write_text("[harness.live]\ntimeout_seconds = 7200\nmin_free_disk_gib = 1\n")
                self.assertEqual(contract.config(), dict(defaults, timeout_seconds=7200, min_free_disk_gib=1))
        self.assertEqual(contract.config(values={"timeout_seconds": 1800, "min_free_disk_gib": 8})["timeout_seconds"], 1800)

    def test_invalid_scope_and_configuration_fail_before_work(self):
        for target in ({"host": "*.example.test", "protocol": "tcp", "ports": [443]},
                       {"cidr": "192.0.2.0/24", "protocol": "icmp", "ports": [443]},
                       {"host": "192.0.2.1", "cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]},
                       {"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [{"start": 90, "end": 80}]}):
            with self.subTest(target=target), self.assertRaises(ValueError):
                contract.compile_scope({"application": "shop", "targets": [target]})
        self.assertEqual(contract.config(values={})["default_engine"], "antifox")
        for values in ({"default_engine": "direct"}, {"timeout_seconds": -1}, {"min_free_disk_gib": -1},
                       {"api_key": "fixture"}, {"artex_api_security": "yes"}, {"artex_api_security": 1},
                       {"artex_planner_guidance": True}, {"artex_planner_guidance": "free text"}):
            with self.assertRaises(ValueError):
                contract.config(values=values)
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            host = FakeHost(temp, data)
            data["scope"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                supervisor.execute(data, host)
            self.assertEqual(host.events, [])

    def test_pins_and_compose_leave_only_loopback_frontends(self):
        pins = contract.locks()
        for engine in contract.PAIR:
            self.assertEqual(pins[engine]["revision"], fixture(engine)["provenance"]["revision"])
            self.assertRegex(pins[engine]["image"], r"@sha256:[0-9a-f]{64}$")
        doc = host_module.compose_document(pins=pins)
        self.assertEqual(doc["services"]["artex"]["ports"], ["127.0.0.1:8787:8787"])
        self.assertEqual(doc["services"]["antifox"]["ports"], ["127.0.0.1:8797:8787"])
        self.assertEqual(doc["services"]["artex"]["environment"]["ARTEX_SANDBOX"], "required")
        env = doc["services"]["artex"]["environment"]
        self.assertFalse(any("BUDGET" in key or "NOISE_PROFILE" in key for key in env))
        for service in doc["services"].values():
            self.assertFalse({"cpus", "mem_limit", "pids_limit"} & service.keys())
        self.assertNotIn("strix", doc["services"])
        self.assertRegex(pins["strix"]["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertRegex(pins["strix"]["sha256"], r"^[0-9a-f]{64}$")
        for name in ("artex-db", "antifox-db", "artex-runner"):
            self.assertNotIn("ports", doc["services"][name])
        for service in doc["services"].values():
            self.assertEqual(service["labels"]["com.vulnops.live.internal"], "isolated")
        self.assertTrue(doc["networks"]["artex-private"]["internal"])
        self.assertEqual(doc["services"]["antifox"]["environment"]["NPM_CONFIG_OFFLINE"], "true")


class AuditGateway(unittest.TestCase):
    def test_operator_login_default_and_cleanup_on_failure(self):
        values = {k: "" for k in host_module.GATEWAY_KEYS}
        temporary = dict(zip(host_module.GATEWAY_KEYS, ("http://192.0.2.1:4141/v1", "audit/model", "ephemeral")))
        network = [{"IPAM": {"Config": [{"Gateway": "192.0.2.1"}]}}]
        with patch.object(host_module, "read_env", return_value=values):
            host = host_module.Host()
        with patch.object(host, "verify_network", return_value=network[0]), patch.object(host_module, "command") as command, \
                patch.object(host_module, "audit_gateway") as login:
            command.return_value.stdout = json.dumps(network)
            login.return_value.__enter__.return_value = temporary
            with self.assertRaisesRegex(RuntimeError, "cancel"):
                with host.model_access() as g:
                    self.assertEqual(host_module.gateway(host.values), temporary)
                    self.assertEqual(g, temporary)
                    raise RuntimeError("cancel")
            login.assert_called_once_with(ROOT, "192.0.2.1", artex=False)
            login.return_value.__exit__.assert_called_once()
            self.assertIs(host.values, values)
            self.assertFalse(any(host.values.values()))

    def test_override_is_explicit_and_partial_override_fails_closed(self):
        with patch.object(host_module, "read_env", return_value={"LIVE_LLM_MODEL": "custom"}):
            host = host_module.Host()
        with patch.object(host_module, "audit_gateway") as login, patch.object(host, "verify_network") as verify:
            with self.assertRaisesRegex(ValueError, "LIVE_LLM_BASE_URL"):
                with host.model_access():
                    self.fail("partial settings were accepted")
            host.values.update(LIVE_LLM_BASE_URL="https://gateway.invalid/v1", LIVE_LLM_API_KEY="test")
            with host.model_access() as g:
                self.assertEqual(g["LIVE_LLM_MODEL"], "custom")
            verify.assert_called_once()
            login.assert_not_called()

    def test_empty_verification_never_opens_model_access(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp, engine="strix")
            data["mode"] = "verify"
            host = FakeHost(temp, data)
            with patch.object(host, "model_access") as access, self.assertRaisesRegex(ValueError, "no eligible"):
                supervisor.execute(data, host)
            access.assert_not_called()
            self.assertFalse(host.events)

    def test_concurrent_calls_match_reversed_replies_and_propagate_disconnect(self):
        from concurrent.futures import ThreadPoolExecutor
        from queue import Queue
        import live_gateway

        class Pipe:
            def __init__(self):
                self.sent, self.received = Queue(), Queue()
                self.stdin, self.stdout = self, iter(self.received.get, None)
            def write(self, text):
                if text.strip():
                    self.sent.put(json.loads(text))
            def flush(self):
                pass

        pipe = Pipe()
        gateway = live_gateway.Replies(pipe)
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs = [pool.submit(gateway.request, {"index": i}) for i in range(3)]
            try:
                calls = [pipe.sent.get(timeout=3) for _ in jobs]
                for call in reversed(calls[1:]):
                    pipe.received.put(json.dumps({"id": call["id"], "body": call["body"]}))
            finally:
                pipe.received.put(None)
            for i, job in enumerate(jobs):
                if i == calls[0]["body"]["index"]:
                    with self.assertRaisesRegex(OSError, "disconnected"):
                        job.result(timeout=3)
                else:
                    self.assertEqual(job.result(timeout=3)["body"]["index"], i)
            with self.assertRaisesRegex(OSError, "disconnected"):
                gateway.request({})

    def test_local_chat_accepts_only_the_pinned_model_and_token(self):
        from http.client import HTTPConnection
        import live_gateway

        class OMP:
            def __init__(self):
                self.stdin = io.StringIO()
                self.stdout = io.StringIO()
            def response(self, status, body):
                self.stdout = io.StringIO(json.dumps({"status": status, "body": body}) + "\n")
            def request(self, body):
                print(json.dumps({"body": body}), file=self.stdin)
                return json.loads(self.stdout.readline())

        with HTTPServer(("127.0.0.1", 0), live_gateway.Chat) as server:
            server.replies = OMP()
            server.bearer, server.model, server.effort = b"Bearer test", "audit/model", "high"
            def request(path=live_gateway.CHAT, token="test", model=server.model, **extra):
                conn = HTTPConnection(*server.server_address, timeout=3)
                conn.request("POST", path, json.dumps({"model": model, "messages": [], **extra}),
                             {"Authorization": "Bearer " + token})
                server.handle_request()
                response = conn.getresponse()
                result = response.status, response.read()
                conn.close()
                return result
            self.assertEqual(request(token="wrong")[0], 401)
            self.assertEqual(request(path="/v1/credential")[0], 404)
            self.assertEqual(request(model="other/model")[0], 403)
            self.assertEqual(server.replies.stdin.getvalue(), "")
            server.replies.response(200, {"choices": []})
            status, body = request(reasoning_effort="low", headers={"api-key": "private"}, tools=[])
            self.assertEqual((status, json.loads(body)), (200, {"choices": []}))
            sent = json.loads(server.replies.stdin.getvalue())
            self.assertEqual(sent["body"], {"model": server.model, "messages": [], "reasoning_effort": "high", "tools": []})
            server.effort = "persistent"
            server.replies.response(200, {"choices": []})
            self.assertEqual(request(reasoning_effort="low")[0], 200)
            self.assertEqual(json.loads(server.replies.stdin.getvalue().splitlines()[-1])["body"]["reasoning_effort"], "persistent")
            server.replies.response(200, "data: [DONE]\n\n")
            self.assertEqual(request(stream=True), (200, b"data: [DONE]\n\n"))
            # Only the standalone ARTEX gateway corrects the empty list selector.
            tool = {"type": "function", "function": {"name": "get_finding_traffic", "parameters": {
                "required": ["finding_id"], "properties": {"binding_id": {"type": "string"}}}}}
            result = {"choices": [{"message": {"tool_calls": [{"type": "function", "function": {
                "name": "get_finding_traffic", "arguments": '{"finding_id":"1","binding_id":""}'}}]}}]}
            server.replies.response(200, result)
            self.assertEqual(json.loads(request(tools=[tool])[1]), result)
            server.artex = True
            server.replies.response(200, result)
            content = json.loads(request(tools=[tool])[1])
            arguments = content["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            self.assertEqual(json.loads(arguments), {"finding_id": "1"})
            server.replies.response(401, {"error": "sensitive provider text"})
            status, body = request()
            self.assertEqual(status, 502)
            self.assertNotIn(b"sensitive", body)


    def test_persistent_must_be_advertised_on_the_exact_route(self):
        import io
        import live_gateway
        from types import SimpleNamespace
        def catalog(efforts):
            body = {"models": [{"provider": "p", "id": "red", "thinking": {"efforts": efforts}},
                               {"provider": "other", "id": "red", "thinking": {"efforts": ["persistent"]}}]}
            return SimpleNamespace(stdin=io.StringIO(), stdout=io.StringIO(json.dumps({"status": 200, "body": body})))
        for model, efforts in (("p/red", ["high"]), ("p/re", ["persistent"])):
            with self.assertRaises(RuntimeError):
                live_gateway.check_catalog(catalog(efforts), model, "persistent")
        process = catalog(["high", "persistent"])
        live_gateway.check_catalog(process, "p/red", "persistent")
        self.assertEqual(json.loads(process.stdin.getvalue())["path"], "/v1/pi/models")


class Adapters(unittest.TestCase):
    def test_native_ids_must_match_and_secrets_never_reach_observations(self):
        for engine, field in (("artex", "finding_id"), ("antifox", "node_id")):
            with self.subTest(engine=engine), server(engine) as service, tempfile.TemporaryDirectory() as temp:
                data = make_data(temp, engine)
                client = service.client()
                client.authenticate()
                tid = service.task["id"]
                detail = service.data["detail"]
                finding = detail.get("finding", detail)
                secret = {"password": "unpublished pass", "nested": [{"access_token": "fixture-marker"}]}
                finding["report"] = json.dumps(secret)
                detail["reproduction"] = {"steps": [{"request": secret, "response": "HTTP 200\n" + json.dumps(secret)}]}
                rows = client.collect(tid)
                self.assertEqual(len(rows), 1)
                supervisor.publish_engine_records(data, [], rows)
                text = (Path(data["workspace"]) / "observations.json").read_text()
                self.assertIn("<redacted>", text)
                for marker in ("unpublished", "fixture-marker"):
                    self.assertNotIn(marker, text)
                for record, key in ((detail, "task_id"), (finding, field), (service.data["traffic"], "task_id")):
                    with patch.dict(record, {key: "999"}):
                        self.assertEqual(client.collect(tid), [])
                service.data["findings"][0].pop(field)
                self.assertEqual(client.collect(tid), [])

    def test_artex_scoped_target_request(self):
        with tempfile.TemporaryDirectory() as temp, server("artex") as service:
            data = make_data(temp, engine="artex")
            client = service.client()
            client.authenticate()
            pending = {"id": 31, "task_id": "7", "status": "pending", "decision_source": "target",
                       "tool_name": "target_fingerprint", "rule_id": None, "conversation_id": None}
            target = {"host": "192.0.2.10", "port": 443, "resolved_ips": ["192.0.2.10"],
                      "reason": "no_pin", "outcome": "requested"}
            audit = {"targets": [target]}
            detail = {**pending, "audit": audit}
            respond = service.overrides
            respond["GET", "/api/intercept/pending"] = 200, {"pending": [pending]}
            respond["GET", "/api/intercept/history/31"] = 200, detail
            respond["GET", "/api/tasks/7/target-pins"] = 200, {"pins": []}
            respond["GET", "/api/intercept/task/7"] = 200, {"items": [pending]}
            route = "/api/intercept/pending/31/decide"
            respond["POST", route] = 200, {"ok": True}
            def check():
                service.requests.clear()
                client.pin_declared_targets("7", data)
                return [(p, body) for method, p, _, body, _ in service.requests if method == "POST"]
            self.assertEqual(check(), [(route, {"decision": "allowed"})])
            for obj, key, value in [
                (pending, "task_id", "8"), (detail, "task_id", "8"), (detail, "id", 32),
                (detail, "rule_id", 9), (detail, "conversation_id", 9), (detail, "status", "denied"),
                (detail, "decision_source", "model"), (audit, "merged_ask", True),
                (audit, "targets", [target, target]), (target, "pin_id", 8),
                (target, "reason", "new_ip"), (target, "reason", "revoked"),
                (target, "host", "192.0.2.11"),
                (target, "redirect_from", "other:80"), (target, "resolved_ips", []),
                (target, "resolved_ips", ["192.0.2.10", "192.0.2.11"]),
            ]:
                with self.subTest(key=key, value=value), patch.dict(obj, {key: value}):
                    self.assertEqual(check(), [])
            for port in (0, 8443):
                with patch.dict(target, {"port": port}):
                    self.assertEqual(check(), [(route, {"decision": "denied"})])
            respond["GET", "/api/tasks/7/target-pins"] = 200, {"pins": [dict(target, status="revoked")]}
            self.assertEqual(check(), [])
            respond["GET", "/api/tasks/7/target-pins"] = 200, {"pins": []}
            respond["GET", "/api/intercept/task/7"] = 200, {"items": [dict(pending, id=22, status="denied")]}
            self.assertEqual(check(), [])

    def test_artex_declared_name_uses_intake_ips_and_exclusions(self):
        scope = {"application": "lab", "targets": [
            {"host": "a.example", "protocol": "tcp", "ports": [443]},
            {"host": "b.example", "protocol": "tcp", "ports": [443]}]}
        def compile_data():
            return {"scope": contract.compile_scope(scope, resolver=lambda h: ["192.0.2.10" if h == "a.example" else "192.0.2.11"]),
                    "endpoints": [{"url": "https://a.example/check"}]}
        target = {"host": "a.example", "port": 443, "resolved_ips": ["192.0.2.10"], "reason": "no_pin",
                  "outcome": "requested"}
        self.assertTrue(api.Artex.declared_target(compile_data(), target))
        self.assertFalse(api.Artex.declared_target(compile_data(), dict(target, resolved_ips=["192.0.2.11"])))
        scope["exclusions"] = [{"cidr": "192.0.2.10/32", "protocol": "tcp", "ports": [443]}]
        self.assertFalse(api.Artex.declared_target(compile_data(), target))

    def test_worker_cache_tracks_both_inputs_and_never_builds_at_runtime(self):
        pins = contract.locks()
        for component, images in (("worker", ("artex", "artex-worker")), ("proxy", ("artex-egress-proxy", "artex-worker")),
                                  ("controller", ("artex",))):
            original = host_module.artex_image(pins, component)
            for key in images:
                with patch.dict(pins[key], image="changed"):
                    self.assertNotEqual(original, host_module.artex_image(pins, component))
            with patch.object(host_module, "command", return_value=Mock(returncode=1)) as run:
                with self.assertRaisesRegex(RuntimeError, "missing prepared"):
                    host_module.prepare_artex(pins, component, offline=True)
                run.assert_called_once_with(["docker", "image", "inspect", original], check=False)

    def test_only_controller_allows_omitted_default_docker_user(self):
        image = {"Config": {}, "Os": "linux", "Architecture": "amd64"}
        with patch.object(host_module, "command", return_value=Mock(returncode=0, stdout=json.dumps([image]))):
            pins = contract.locks()
            self.assertEqual(host_module.prepare_artex(pins, "controller", offline=True), image)
            for component in ("worker", "proxy"):
                with self.assertRaisesRegex(RuntimeError, "platform or user"):
                    host_module.prepare_artex(pins, component, offline=True)

    def test_host_authenticates_before_checking_protected_build_identity(self):
        for engine in contract.PAIR:
            with self.subTest(engine=engine), tempfile.TemporaryDirectory() as temp, server(engine) as service:
                with patch.object(host_module, "read_env", return_value={}):
                    host = host_module.Host(state=Path(temp), env_file=Path(temp) / "engines.env")
                with patch.object(host_module, "prepare_artex", return_value={"Id": "sha256:local"}) as prepare, \
                     patch.object(host_module.os, "chown") as chown, patch.object(host, "compose"), patch.object(host, "firewall"), \
                     patch.object(host, "verify_network", return_value={"Containers": {}}), patch.object(host, "verify_service"), \
                     patch.object(host, "is_running", return_value=False), \
                     patch.object(host, "assert_no_foreign_workers"), patch.object(host, "remove_workers"), \
                     patch.object(host, "worker_inventory", return_value=([], [])), \
                     patch.object(host, "client", side_effect=lambda _: service.client()):
                    self.assertEqual(host.start(engine).health()["version"], service.data["health"]["version"])
                    if engine == "artex":
                        for component in ("controller", "worker", "proxy"):
                            prepare.assert_any_call(host.pins, component, offline=True)
                        self.assertEqual(host.environment()["ARTEX_CONTROLLER_IMAGE"], "sha256:local")
                        self.assertEqual(host.environment()["ARTEX_WORKER_IMAGE"], "sha256:local")
                    else:
                        prepare.assert_not_called()
                    chown.assert_called_once_with(Path(temp) / "artex/data", 0, 10001)
                    self.assertEqual((Path(temp) / "artex/data").stat().st_mode & 0o777, 0o750)
                    first_health = next(row for row in service.requests if row[1] == "/api/health")
                    self.assertEqual(first_health[4], "Bearer fixture-session")
                    service.data["health"]["version"] = "unexpected-build"
                    with self.assertRaisesRegex(RuntimeError, "health version differs"):
                        host.start(engine)

    def test_startup_leaves_native_scheduling_and_task_defaults_untouched(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            data["live_config"] = contract.config(values={})
            for engine in contract.PAIR:
                with self.subTest(engine=engine), server(engine) as service:
                    client = service.client()
                    client.authenticate()
                    client.prepare_settings()
                    self.assertEqual([r[3] for r in service.requests if r[1] == "/api/settings"], [{"web_search_enabled": False}])
                    client.prepare_settings()
                    writes = [r[3] for r in service.requests if r[:2] == ("PUT", "/api/tools/ask_operator")]
                    self.assertEqual(writes, [{"agents": ["pentest"], "description": "human input", "enabled": True,
                                               "schema": {"type": "object"}}] if engine == "artex" else [])
                    client.create(data, 3)
                    body = next(row[3] for row in service.requests if row[:2] == ("POST", "/api/tasks"))
                    self.assertFalse({"timeout_seconds", "plan_quiet_mode", "coverage_enabled", "seed_first_intent"} & body.keys())

    def test_unavailable_or_unchanged_operator_tool_blocks_unattended_launch(self):
        with server("artex") as service:
            client = service.client()
            client.authenticate()
            service.overrides["PUT", "/api/tools/ask_operator"] = (200, {"ok": True})
            with self.assertRaisesRegex(api.APIError, "interactive worker binding"):
                client.prepare_settings()
            service.overrides["GET", "/api/tools"] = (200, {"tools": []})
            with self.assertRaisesRegex(api.APIError, "missing or ambiguous"):
                client.prepare_settings()

    def test_collect_preserves_late_rows_and_full_redacted_text(self):
        rows = [{"id": i, "summary": "x" * 13000 + " end"} for i in range(1, 132)]
        client = api.Artex("http://fixture.invalid", "test")
        with patch.object(client, "optional", side_effect=lambda route, default: default), \
                patch.object(api.time, "monotonic", side_effect=range(0, 50000, 121)):
            result = client.collect_rows("7", rows, "id", "/api/findings/")
        self.assertEqual(len(result), len(rows))
        self.assertTrue(all(row["claim"].endswith(" end") for row in result))

    def test_verification_goal_redacts_credentials_without_losing_neighboring_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            title = "Missing authorization: owner checks absent"
            data.update(mode="verify", cases=[{
                "title": title,
                "trace": [
                    "GET /status HTTP/1.1\r\nAuthorization: Negotiate private-a\r\n"
                    "X-Request-Id: public-a\r\naUtHoRiZaTiOn: Custom private-b more\r\nAccept: text/plain",
                    "curl -H 'Authorization: Custom private-c'\nrequest authorization: custom private-f",
                    'POST password="one, private-d; two" method=update',
                    r"passwd='it\'s private-e' status=denied",
                ],
            }])
            for adapter in (api.Artex, api.AntiFox):
                client = adapter("http://fixture.invalid", "test")
                goal = client.create_body(data, 3)["goal"]
                self.assertNotIn("private-", goal)
                case, = json.loads(goal)["cases"]
                self.assertEqual(case["title"], title)
                headers, command, form, log = case["trace"]
                self.assertIn("X-Request-Id: public-a\r\n", headers)
                self.assertTrue(headers.endswith("\r\nAccept: text/plain"))
                self.assertEqual(command.count("<redacted>"), 2)
                self.assertEqual(form, "POST password=<redacted> method=update")
                self.assertEqual(log, "passwd=<redacted> status=denied")

    def test_artex_verification_keeps_its_target_gate_without_report_coaching(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp, "artex")
            client = api.Artex("http://fixture.invalid", "test")
            data.update(mode="verify", cases=[{"id": "audit:F-1", "claim": "Anonymous access"}])
            body = client.create_body(data, 3)
            self.assertEqual(json.loads(body["goal"])["cases"], data["cases"])
            self.assertNotIn("worker directory", body["goal"])
            self.assertTrue(body["target_gate"])
            self.assertEqual(body["intercept_rules"], contract.intercept_rules(data["scope"]))

    def test_expired_local_session_recovers_the_same_task(self):
        for engine in contract.PAIR:
            with self.subTest(engine=engine), server(engine) as service:
                client = service.client()
                client.token = "expired"
                tid = service.task["id"]
                budget = Mock(return_value=2)
                client.request_budget = budget
                self.assertEqual(client.task(tid)["id"], tid)
                path = "/api/tasks/" + tid
                self.assertEqual([(x[1], x[4]) for x in service.requests], [
                    (path, "Bearer expired"), ("/api/auth/login", None), (path, "Bearer fixture-session")])
                self.assertEqual(budget.call_count, 3)
                client.token = "expired"
                client.control(tid, "pause")
                self.assertTrue(service.task["paused"])
                self.assertEqual(service.requests[-1][3], {"action": "pause"})

    def test_session_renewal_fails_closed(self):
        with server("antifox") as service:
            client = service.client()
            for code, login_code, paths in [
                (403, 200, ["/api/tasks"]),
                (401, 401, ["/api/tasks", "/api/auth/login"]),
                (401, 200, ["/api/tasks", "/api/auth/login", "/api/tasks"]),
            ]:
                service.requests.clear()
                client.token = "expired"
                service.overrides["GET", "/api/tasks"] = code, {"error": "private error"}
                service.overrides["POST", "/api/auth/login"] = login_code, {"token": "still-invalid"}
                with self.assertRaisesRegex(api.APIError, f"HTTP {code}$"):
                    client.tasks()
                self.assertEqual([x[1] for x in service.requests], paths)

    def test_artex_requires_active_capture_binding_and_scoped_egress(self):
        with server("artex") as service:
            client = service.client()
            client.authenticate()
            active = {"traffic_capture": True, "agent_traffic_binding": True, "global_proxy_set": True}
            for key in active:
                service.overrides["GET", "/api/settings"] = 200, {**active, key: False}
                with self.assertRaisesRegex(api.APIError, "traffic capture"):
                    client.configure({})
            self.assertNotIn("/api/tasks", [r[1] for r in service.requests])

    def test_authentication_creation_and_distinct_controls(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            for engine in contract.PAIR:
                with self.subTest(engine=engine), server(engine) as service:
                    client = service.client()
                    client.authenticate(); client.authenticate()
                    profile = client.configure({"LIVE_LLM_BASE_URL": service.base + "/v1", "LIVE_LLM_MODEL": "fixture-model", "LIVE_LLM_API_KEY": "fixture-key"})
                    tid = client.create(data, profile)
                    body = next(row[3] for row in service.requests if row[:2] == ("POST", "/api/tasks"))
                    self.assertNotIn("timeout_seconds", body)
                    self.assertIn("192.0.2.10", body["goal"])
                    assignment = json.loads(body["goal"])
                    self.assertEqual(assignment, {"objective": "Assess the authorized scope and report findings.",
                                                  "scope": data["scope"], "endpoints": data["endpoints"]})
                    settings = next(row[3] for row in service.requests if row[:2] == ("PUT", "/api/settings"))
                    self.assertTrue(settings["traffic_capture"])
                    self.assertEqual(settings["global_proxy"], "http://127.0.0.1:8811" if engine == "artex" else "")
                    self.assertEqual(settings.get("agent_traffic_binding", False), engine == "artex")
                    if engine == "artex":
                        self.assertTrue(body["target_gate"])
                        self.assertEqual(body["llm_profile_ids"], [3])
                        self.assertEqual(body["intercept_rules"], contract.intercept_rules(data["scope"]))
                        with self.assertRaises(ValueError): client.control(tid, "rerun")
                        client.control(tid, "resume_planning")
                    else:
                        self.assertEqual(body["egress"], "direct")
                        self.assertTrue(any(row[:2] == ("POST", "/api/llm/pool") and row[3] == {"enabled": False} for row in service.requests))
                        with self.assertRaises(ValueError): client.control(tid, "resume_planning")
                        client.control(tid, "rerun")
                    client.pause(tid)
                    before = len([r for r in service.requests if r[1].endswith("/control")])
                    client.pause(tid)
                    self.assertEqual(len([r for r in service.requests if r[1].endswith("/control")]), before)
                    self.assertEqual(client.health()["version"], service.data["health"]["version"])

    def test_only_explicit_native_verification_marks_an_engine_confirmation(self):
        data = fixture("artex")
        for status in ("verified", "unverified", "false_positive", None):
            finding = dict(data["findings"][0], verification_status=status)
            row = api.normalized("artex", "7", "19", finding, data["detail"], data["traffic"])
            self.assertEqual(row.get("engine_confirmed", False), status == "verified")
            contract.checked_publication(row, "live-engine.schema.json", "observation")

    def test_artex_refs_resolve_the_original_exchange_and_exclude_payloads(self):
        data = fixture("artex")
        binding = data["traffic"]["bindings"][0]
        binding.update(note="private annotation")
        binding["snapshot"].update(source_traffic_id="1798075336-0074", req_head="private header", resp_body="private body")
        row = api.normalized("artex", "7", "19", data["findings"][0], data["detail"], data["traffic"])
        self.assertEqual(row["traffic_refs"], [{"id": "1798075336-0074", "role": "verification",
                                                "sha256": contract.digest(binding)}])
        self.assertEqual(row["urls"], ["https://shop.audit.internal/control"])
        self.assertNotIn("private", json.dumps(row))

    def test_artex_invalid_bindings_do_not_become_exchange_refs(self):
        data = fixture("artex")
        binding = data["traffic"]["bindings"][0]
        snap = binding["snapshot"]
        missing = {k: v for k, v in snap.items() if k != "source_traffic_id"}
        invalid = [{"id": "52"}, {**binding, "snapshot": missing}, {**binding, "snapshot_id": "unrelated"},
                   {k: v for k, v in binding.items() if k != "finding_id"}, {**binding, "finding_id": "20"},
                   {**binding, "role": "raw response"}, {k: v for k, v in binding.items() if k != "snapshot_id"},
                   {**binding, "snapshot_id": "", "snapshot": {**snap, "id": ""}},
                   {"snapshot": {k: v for k, v in snap.items() if k != "id"}}]
        for ref in (None, "", " ", 52, {"body": "private"}, "GET / HTTP/1.1", "id\nprivate", "x" * 129):
            invalid.append({**binding, "snapshot": {**snap, "source_traffic_id": ref}})
        row = api.normalized("artex", "7", "19", data["findings"][0], data["detail"], {"bindings": invalid})
        self.assertEqual(row["traffic_refs"], [])
        self.assertEqual(row["urls"], [])
        self.assertEqual(row["id"], "artex:7:19")
        mixed = {"bindings": [*invalid, binding]}
        row = api.normalized("artex", "7", "19", data["findings"][0], data["detail"], mixed)
        self.assertEqual([ref["id"] for ref in row["traffic_refs"]], ["fixture-exchange"])

    def test_pinned_finding_id_mapping_traffic_and_usage(self):
        for engine, tid, fid in (("artex", "7", "19"), ("antifox", "8", "41")):
            with self.subTest(engine=engine), server(engine) as service:
                client = service.client(); client.authenticate()
                client.configure({"LIVE_LLM_BASE_URL": service.base + "/v1", "LIVE_LLM_MODEL": "fixture-model", "LIVE_LLM_API_KEY": "fixture-key"})
                rows = client.collect(tid)
                self.assertEqual([r["id"] for r in rows], [f"{engine}:{tid}:{fid}"])
                self.assertEqual(rows[0]["urls"], ["https://shop.audit.internal/control"])
                self.assertEqual([ref["id"] for ref in rows[0]["traffic_refs"]], ["fixture-exchange"])
                contract.checked_publication(rows[0], "live-engine.schema.json", "observation")
                query = next(r[2] for r in service.requests if r[1] == ("/api/exploration/findings/export" if engine == "artex" else "/api/exploration/findings"))
                self.assertEqual(query.get("task_id" if engine == "artex" else "task"), [tid])
                self.assertNotIn("task" if engine == "artex" else "task_id", query)
                usage = client.usage(tid)
                self.assertEqual(usage["input_tokens"], 90 if engine == "artex" else 120)
                if engine == "artex": self.assertGreater(usage["estimated_cost_eur"], 0)

    def test_incomplete_duplicate_and_empty_results(self):
        for engine in contract.PAIR:
            with self.subTest(engine=engine), server(engine) as service:
                client = service.client(); client.authenticate()
                tid = service.task["id"]
                original = copy.deepcopy(service.data["findings"][0])
                service.data["findings"] += [copy.deepcopy(original), {"id": "bad"}, {**original, "task_id": "999"}]
                prefix = "/api/exploration/findings/19" if engine == "artex" else "/api/findings/41"
                service.overrides["GET", prefix] = (503, {"error": "fixture incomplete detail"})
                service.overrides["GET", prefix + "/traffic"] = (200, None)
                rows = client.collect(tid)
                self.assertEqual(len(rows), 1)
                self.assertGreaterEqual(len(client.limitations), 3)
                service.data["findings"] = [original, {**original, "summary": "conflicting fixture"}]
                self.assertEqual(client.collect(tid), [])
                self.assertTrue(any("conflicting" in text for text in client.limitations))
                service.data["findings"] = []
                self.assertEqual(client.collect(tid), [])

    def test_gateway_requires_a_chat_completions_tool_call(self):
        with server("artex") as service:
            values = {"LIVE_LLM_BASE_URL": service.base + "/v1", "LIVE_LLM_MODEL": "fixture-model", "LIVE_LLM_API_KEY": "fixture-key"}
            self.assertTrue(api.check_gateway(values)["tool_calling"])
            service.overrides["POST", "/v1/chat/completions"] = (200, {"choices": [{"message": {"content": "ok"}}]})
            with self.assertRaisesRegex(api.APIError, "required Chat Completions tool call"):
                api.check_gateway(values)

    def test_docx_uses_native_node_ids_and_never_exports_an_empty_set(self):
        with server("antifox") as service:
            client = service.client(); client.authenticate()
            before = len(service.requests)
            self.assertIsNone(client.export_docx("8", []))
            self.assertEqual(len(service.requests), before)
            content = client.export_docx("8", ["41", "12", "41"])
            bundle.valid_docx(content)
            request = next(row for row in service.requests if row[1] == "/api/report/generate")
            self.assertEqual(request[2], {"task": ["8"], "locale": ["en-US"], "format": ["docx"], "finding_ids": ["12,41"]})


class Supervisor(unittest.TestCase):
    def test_status_poll_ignores_old_setting_but_respects_cancel(self):
        for cancel, status in ((True, "cancelled"), (False, "completed")):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temp:
                data = make_data(temp, "artex")
                host, clock = FakeHost(temp, data), Clock()
                client = host.clients["artex"]
                poll = client.task
                def slow(tid):
                    self.assertEqual(client.request_budget(), float("inf"))
                    clock.sleep(4)
                    return poll(tid)
                client.task = slow
                supervisor.execute(data, host, monotonic=clock.monotonic, wall_time=clock.wall, sleep=clock.sleep,
                                   cancelled=lambda: cancel and clock.value >= 1)
                row = supervisor.private_records(data, host.state)[0][0]
                self.assertEqual((row["status"], row["cleanup"]), (status, "complete"))
                self.assertTrue(row["usage"])

    def test_native_run_can_finish_after_the_old_lease(self):
        self.data["live_config"]["timeout_seconds"] = 120
        for client in self.host.clients.values():
            client.statuses = ["running", "done"]
        with patch.object(supervisor, "process_start", return_value="fixture"), \
                supervisor.ownership(self.data, self.host.state, Path(self.temp.name) / "test.lock"):
            lease = json.loads((self.host.state / "current-run.json").read_text())
            self.assertEqual(lease["deadline"], 0)
            self.clock.sleep = lambda seconds: setattr(self.clock, "value", self.clock.value + 7200)
            self.execute()
        self.assertGreater(self.clock.value, 7200)
        self.assertEqual([(r["status"], r["deadline_unix"]) for r in self.records()[0]], [("completed", 0)] * 2)

    def test_loss_of_lease_closes_access_and_prevents_second_engine(self):
        client = self.host.clients["artex"]
        original = client.task
        def lose_owner(tid):
            (self.host.state / "current-run.json").unlink()
            return original(tid)
        client.task = lose_owner
        with patch.object(supervisor, "process_start", return_value="fixture"), \
                supervisor.ownership(self.data, self.host.state, Path(self.temp.name) / "test.lock"):
            self.execute()
        self.assertEqual([r["status"] for r in self.records()[0]], ["cancelled", "not_started"])
        self.assertIn(("firewall", "closed"), self.host.events)
        self.assertFalse(self.host.running)

    def test_probe_loses_ownership_on_missing_or_changed_lease(self):
        path = self.host.state / "current-run.json"
        def owned():
            return supervisor.owns_run(self.host.state, self.data["run"])
        with patch.object(supervisor, "process_start", return_value="fixture"), \
                supervisor.ownership(self.data, self.host.state, Path(self.temp.name) / "test.lock"):
            self.assertTrue(owned())
            lease = json.loads(path.read_text())
            for change in ({"run": "foreign"}, {"pid": 0}, {"start_ticks": "other"}):
                put(path, dict(lease, **change))
                self.assertFalse(owned())
            path.write_text("{")
            self.assertFalse(owned())
            path.unlink()
            self.assertFalse(owned())

    def test_idle_watchdog_does_not_take_the_engine_lock(self):
        cli = program("live-engines")
        with patch.object(cli, "STATE", self.host.state), patch.object(cli, "Host", return_value=self.host), \
                patch.object(cli, "ownership", side_effect=AssertionError), patch("os.geteuid", return_value=0), \
                patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), patch("signal.signal"):
            self.assertEqual(cli.main(["recover", "--watchdog"]), 0)
            lock = self.host.state / "lock"
            with supervisor.host_lock(self.host.state, lock), patch.object(cli, "LOCK", lock), \
                    patch.object(cli, "close_firewall", side_effect=AssertionError):
                put(self.host.state / "current-run.json", {"run": self.data["run"], "deadline": 0})
                self.assertEqual(cli.main(["recover", "--watchdog"]), 0)
                (self.host.state / "current-run.json").write_text("{")
                self.assertEqual(cli.main(["recover", "--watchdog"]), 0)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = make_data(self.temp.name)
        self.host = FakeHost(self.temp.name, self.data)
        self.clock = Clock()
    def execute(self, **kwargs):
        return supervisor.execute(self.data, self.host, monotonic=self.clock.monotonic, wall_time=self.clock.wall, sleep=self.clock.sleep, **kwargs)
    def test_artex_polls_during_four_second_fingerprint_window(self):
        self.data["engine"] = "artex"
        self.data["live_config"].update(timeout_seconds=30, poll_seconds=5)
        client = self.host.clients["artex"]
        client.statuses = ["running", "running", "done"]
        with patch.object(client, "pin_declared_targets") as pin:
            self.execute()
        self.assertEqual(pin.call_count, 3)
        self.assertLess(self.clock.value, 4)

    def test_strix_native_ids_cleanup_and_replay_boundary(self):
        self.data.update(engine="strix", run="20261222T145900Z-a123456789ab")
        run = self.data["run"]
        client = self.host.clients["strix"]
        row = api.normalized("strix", run, "vuln-0001", {"summary": "Check the fixture",
                             "enr_target": self.host.endpoint + "?private=hidden"}, {}, [])
        with patch.object(client, "create", return_value=run) as create, patch.object(client, "collect", return_value=[row]):
            client.native = {"status": "running"}
            with patch.object(client, "tasks", return_value=[]):
                self.execute()
                self.execute()
                create.assert_called_once()
        receipts, rows = self.records()
        self.assertEqual(receipts[0]["task_id"], run)
        self.assertEqual(receipts[0]["cleanup"], "complete")
        self.assertNotIn("private=hidden", json.dumps(rows))
        self.assertEqual(rows[0]["id"], "strix:" + run + ":vuln-0001")
        self.assertEqual(bundle.load_records(self.data, self.host.state)["replays"], {})
        self.assertEqual(self.host.running, set())
        for key in ("../escape", "vuln-01", "vuln-0001/../../id"):
            with self.assertRaises(ValueError):
                api.normalized("strix", run, key, {}, {}, [])

    def records(self):
        return supervisor.private_records(self.data, self.host.state)

    def test_sequence_receipts_and_idempotent_restart(self):
        self.execute()
        receipts, rows = self.records()
        self.assertEqual([r["engine"] for r in receipts], ["artex", "antifox"])
        self.assertEqual([r["status"] for r in receipts], ["completed", "completed"])
        self.assertEqual(receipts[0]["artex_ledger"]["task_id"], receipts[0]["task_id"])
        self.assertEqual(receipts[0]["native_coverage"]["needs_follow_up"], 0)
        self.assertNotIn("artex_ledger", receipts[1])
        self.assertEqual(len(rows), 2)
        events = self.host.events
        self.assertLess(events.index(("firewall", "open")), events.index(("artex", "create")))
        self.assertLess(events.index(("artex", "create")), events.index(("artex", "recorder")))
        self.assertLess(events.index(("artex", "recorder")), events.index(("artex", "cleanup")))
        self.assertLess(events.index(("artex", "cleanup")), events.index(("antifox", "start")))
        starts = sum(operation == "start" for _, operation in events)
        self.execute()
        self.assertEqual(sum(operation == "start" for _, operation in events), starts)
        self.assertEqual(self.records(), (receipts, rows))

    def test_engine_failure_keeps_the_other_engine_usable(self):
        self.host.clients["artex"].create_error = "fixture task creation failed"
        self.execute()
        receipts, rows = self.records()
        self.assertEqual([r["status"] for r in receipts], ["failed", "completed"])
        self.assertEqual([r["engine"] for r in rows], ["antifox"])

    def test_cleanup_failure_prevents_the_next_engine(self):
        self.host.cleanup_error = "artex"
        self.execute()
        receipts, rows = self.records()
        self.assertEqual([r["status"] for r in receipts], ["cleanup_failed", "not_started"])
        self.assertNotIn(("antifox", "start"), self.host.events)
        self.assertIsNone(receipts[1]["started_at"])
        self.assertEqual(len(rows), 1)

    def test_interrupted_poll_and_create_reconcile_once(self):
        client = self.host.clients["artex"]
        create, poll = client.create, client.task
        def lost(*args):
            create(*args)
            raise api.TransportError("reply lost")
        def transient(tid):
            client.task = poll
            self.clock.sleep(7200)
            raise api.TransportError("status unknown")
        client.create, client.task = lost, transient
        self.execute()
        receipts, rows = self.records()
        self.assertEqual(receipts[0]["status"], "completed")
        self.assertEqual(receipts[0]["deadline_unix"], 0)
        self.assertEqual(self.host.events.count(("artex", "create")), 1)
        self.assertEqual(len(rows), 2)

    def test_cancel_keeps_partial_observations(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp); host = FakeHost(temp, data); clock = Clock()
            host.clients["artex"].statuses = ["running"]
            supervisor.execute(data, host, monotonic=clock.monotonic, wall_time=clock.wall, sleep=clock.sleep, cancelled=lambda: clock.value >= 1)
            saved, observations = supervisor.private_records(data, host.state)
            self.assertEqual([r["status"] for r in saved], ["cancelled", "not_started"])
            self.assertEqual(len(observations), 1)
            self.assertNotIn(("antifox", "start"), host.events)

    def test_cancel_before_start_still_has_complete_honest_receipts(self):
        self.execute(cancelled=lambda: True)
        self.assertEqual([r["status"] for r in self.records()[0]], ["not_started", "not_started"])
        self.assertFalse(any(operation == "start" for _, operation in self.host.events))

    def test_recorded_deadline_cannot_be_reset_on_resume(self):
        self.data["engine"] = "artex"; put(Path(self.data["input"]), self.data)
        client = self.host.clients["artex"]
        client.native = {"id": "7", "name": "vulnops-" + self.data["run"] + "-artex", "status": "paused", "paused": True}
        receipt = supervisor.new_receipt(self.data, "artex", self.host.pins, "fixture-model", wall_time=lambda: 990)
        receipt.update(task_id="7", status="running", deadline_unix=992)
        supervisor.save_record(self.host.state / "runs" / self.data["run"] / "artex", receipt, [])
        self.execute()
        row = self.records()[0][0]
        self.assertEqual((row["status"], row["deadline_unix"]), ("timeout", 992))
        self.assertNotIn(("artex", "create"), self.host.events)
        self.assertNotIn(("artex", "resume"), self.host.events)
        self.assertNotIn(("firewall", "open"), self.host.events)

    def test_orphan_recovery_recovers_created_but_unrecorded_task_id(self):
        receipt = supervisor.new_receipt(self.data, "artex", self.host.pins, "fixture-model")
        supervisor.save_record(self.host.state / "runs" / self.data["run"] / "artex", receipt, [])
        self.host.clients["artex"].create(self.data, 3)
        self.host.running.add("artex")
        with patch.object(supervisor, "ROOT", Path(self.data["harness_root"])):
            supervisor.recover_orphans(self.host, {"input": self.data["input"], "run": self.data["run"]})
        saved, rows = self.records()
        self.assertEqual(saved[0]["task_id"], "7")
        self.assertEqual(saved[0]["status"], "cancelled")
        self.assertEqual(saved[1]["status"], "not_started")
        self.assertEqual(len(rows), 1)
        self.assertIn(("probes", "cleanup"), self.host.events)

    def test_host_lock_refuses_a_second_job_and_cleans_lease(self):
        lock = Path(self.temp.name) / "host.lock"
        with supervisor.ownership(self.data, self.host.state, lock):
            with self.assertRaisesRegex(RuntimeError, "live engine is busy"):
                with supervisor.ownership(self.data, self.host.state, lock):
                    self.fail("second job acquired the lock")
        self.assertFalse((self.host.state / "current-run.json").exists())

    @unittest.skipUnless(platform.system() == "Linux", "requires Linux process identity")
    def test_cancellation_checks_process_identity_and_waits_for_exit(self):
        child = subprocess.Popen([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready',flush=True); time.sleep(60)"], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            identity = supervisor.process_start(child.pid)
            self.assertTrue(identity)
            lease = {"run": self.data["run"], "pid": child.pid, "start_ticks": identity + "-wrong"}
            put(self.host.state / "current-run.json", lease)
            supervisor.cancel_run(self.data["run"], self.host.state, wait_seconds=0.1)
            self.assertIsNone(child.poll(), "a mismatched process identity was signalled")
            lease["start_ticks"] = identity
            put(self.host.state / "current-run.json", lease)
            supervisor.cancel_run(self.data["run"], self.host.state, wait_seconds=0.1)
            self.assertEqual(child.wait(timeout=2), -9)
            self.assertFalse(supervisor.owner_alive(lease))
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
            child.stdout.close()


class ReplayPublication(unittest.TestCase):
    def test_chain_risk_and_case_counts_are_independent_of_engine_and_title(self):
        from live_risk import reporting, service_risk
        self.assertEqual(service_risk("critical", "takeover"), "critical")
        self.assertEqual(service_risk("low", "other"), "low")
        for engine in ("artex", "antifox", "strix"):
            with self.subTest(engine=engine), tempfile.TemporaryDirectory() as temp:
                data = make_data(temp, engine=engine)
                key, rid = "advantage:route", "RP-" + "7" * 16
                data.update(mode="verify", cases=[dict(id=key, severity="critical", finding_kind="chain",
                                                       baseline_ids=["role", "state"])])
                work = Path(data["workspace"])
                script, url = "helpers/control.py", "https://192.0.2.10/api"
                (work / "helpers").mkdir()
                (work / script).write_bytes(b"fixture")
                tid, fid = (("20260101T000000Z-" + "0" * 12, "vuln-0001") if engine == "strix" else ("1", "2"))
                obs = api.normalized(engine, tid, fid, {"name": "Unrelated label", "severity": "low", "cvss": 3.1}, {}, [])
                contract.checked_publication(obs, "live-engine.schema.json", "observation")
                put(work / "engine-reviews.json", [dict(observation_id=obs["id"], cases=[key],
                                                        outcome="reproduced", replays=[rid])])
                records = dict(observations=[obs], receipts=[dict(engine=engine, observation_count=1)],
                               replays={rid: dict(script=script, script_sha256=hashlib.sha256(b"fixture").hexdigest(),
                                   exit_code=0, limitation="", result=dict(outcome="reproduced", response_urls=[url]))})
                impact = dict(effect="takeover", severity="medium", reason="Control passed to the second actor.",
                              replay=rid, chain=True)
                row = dict(cases=[key], outcome="reproduced", replays=[rid], response_urls=[url],
                           scripts=[script], assessment=impact)
                bundle.verify_reviews(data, [row], records)
                risk, = reporting(data, records, [row])["risk_assessments"]
                self.assertEqual((risk["service_risk"], risk["baseline_ids"]), ("high", ["role", "state"]))
                self.assertEqual((risk["native"][0]["cvss"], risk["native"][0]["severity"]), (3.1, "low"))
                self.assertEqual(risk["source_severity"], "critical")
                for change in (dict(replay="RP-" + "8"*16), dict(chain=False), dict(reason=" "),
                               dict(effect="unknown"), dict(severity="emergency")):
                    with self.assertRaises(ValueError):
                        bundle.verify_reviews(data, [dict(row, assessment={**impact, **change})], records)
                with self.assertRaisesRegex(ValueError, "independent replay"):
                    bundle.verify_reviews(data, [dict(row, outcome="unresolved")], records)

    def test_workspace_mirrors_never_follow_links(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            workspace = Path(data["workspace"])
            outside = Path(temp) / "outside"
            outside.mkdir()
            sentinel = outside / "sentinel"
            sentinel.write_text("unchanged")
            (workspace / "replays").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError):
                contract.mirror_json(data, "example.json", {}, replay=True)
            self.assertFalse((outside / "example.json").exists())
            with self.assertRaises(ValueError):
                contract.mirror_json(data, str(sentinel), {})
            (workspace / f".observations.json.{os.getpid()}.tmp").symlink_to(sentinel)
            (workspace / "observations.json").symlink_to(sentinel)
            supervisor.publish_engine_records(data, [], [])
            self.assertFalse((workspace / "observations.json").is_symlink())
            self.assertEqual(sentinel.read_text(), "unchanged")

    def test_reused_helper_case_binding_and_grouped_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp)
            data["mode"] = "verify"  # Legacy verification, before explicit case-to-replay mapping.
            work = Path(data["workspace"])
            script = "helpers/control.py"
            (work / "helpers").mkdir()
            (work / script).write_text("print(1)")
            records = {"observations": [], "replays": {}, "receipts": [], "reviews": []}
            results = []
            for i in ("1", "2"):
                rid = "RP-" + i * 16
                url = "https://192.0.2.10/" + i
                records["replays"][rid] = {"script": script, "script_sha256": hashlib.sha256(b"print(1)").hexdigest(),
                    "exit_code": 0, "limitation": "", "result": {"outcome": "reproduced", "response_urls": [url]}}
                results.append({"cases": ["audit:F-00" + i], "outcome": "reproduced", "scripts": [script], "response_urls": [url]})
            bundle.verify_reviews(data, results, records)
            self.assertEqual([r["replays"] for r in records["case_replays"]], [[rid] for rid in records["replays"]])
            with self.assertRaisesRegex(ValueError, "separate results"):
                bundle.verify_reviews(data, [results[0], {**results[0], "cases": ["audit:F-002"]}], records)
            results[0]["cases"].append("advantage:AF-001")
            records["reviews"] = [{"observation_id": oid, "cases": ["audit:F-001"]} for oid in ("artex:7:19", "antifox:8:41")]
            put(work / "operator-metrics.json", {"material_findings_missed_by_direct": ["audit:F-001"]})
            metrics = bundle.metrics(data, records, results)
            self.assertEqual((metrics["accepted_findings"], metrics["duplicate_observations"]), (2, 1))
            summary = bundle.reporting({**data, "mode": "verify"}, {**records, "reviews": []}, results)
            self.assertEqual(summary["outcome_counts"]["reproduced"], 3)
            self.assertEqual(summary["disposition_counts"], {"reproduced": 3})
            self.assertTrue(all(r["service_risk"] is None for r in summary["risk_assessments"]))

    def test_browser_verdict_needs_fresh_session_control_and_observed_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp, engine="direct")
            data["mode"] = "verify"
            host = FakeHost(temp, data)
            helper = Path(data["workspace"]) / "helpers/view.py"
            helper.parent.mkdir()
            helper.write_text("print('view')\n")
            row = dict(cases=["CASE-1"], method="browser", outcome="reproduced",
                       response_urls=[host.endpoint], scripts=["helpers/view.py"])
            evidence = dict(method="browser", fresh_session=True, control="No change in clean profile.",
                            observed="Isolated page marker changed.", browser_marker=True)

            def verify(observation):
                def runner(*args, **kwargs):
                    return 0, json.dumps(dict(outcome=row["outcome"], response_urls=row["response_urls"],
                                             observation=json.dumps(observation))).encode()
                receipt = replay.replay(data, host, row["scripts"][0], runner=runner)
                records = dict(observations=[], replays={receipt["id"]: receipt}, receipts=[])
                bundle.verify_reviews(data, [row], records)
                self.assertEqual(bundle.reporting(data, records, [row])["risk_assessments"][0]["method"], "browser")

            for change in (dict(fresh_session=False), dict(method="http"), dict(browser_marker=False),
                           dict(control=""), dict(observed="")):
                with self.assertRaises(ValueError):
                    verify(dict(evidence, **change))
            verify(evidence)
            row["outcome"] = "contradicted"
            with self.assertRaises(ValueError):
                verify(evidence)
            verify(dict(evidence, observed="Both sessions denied.", browser_marker=False))

    def test_scoped_verification_requires_replay_without_engine_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp, engine="direct"); data["mode"] = "verify"
            host = FakeHost(temp, data)
            helper = Path(data["workspace"]) / "helpers/control.py"
            helper.parent.mkdir(); helper.write_text("print('checked control')\n")
            row = {"cases": ["CASE-1"], "outcome": "contradicted", "response_urls": [host.endpoint], "scripts": ["helpers/control.py"]}
            records = {"observations": [], "replays": {}, "receipts": []}
            with self.assertRaisesRegex(ValueError, "independent replay"):
                bundle.verify_reviews(data, [row], records)
            def observed_control(_data, _host, _argv, **_kwargs):
                return 0, json.dumps({"outcome": "contradicted", "response_urls": [host.endpoint], "observation": "The control rejected the request."}).encode()
            receipt = replay.replay(data, host, "helpers/control.py", runner=observed_control)
            records["replays"][receipt["id"]] = receipt
            bundle.verify_reviews(data, [row], records)
            self.assertEqual(records["case_replays"], [{"cases": ["CASE-1"], "outcome": "contradicted", "replays": [receipt["id"]]}])
            self.assertEqual(bundle.reporting(data, records, [row])["disposition_counts"], {"contradicted": 1})

    def test_replay_publication_docx_selection_and_source_handoff(self):
        with tempfile.TemporaryDirectory() as temp, server("antifox") as service:
            scope = contract.compile_scope({"application": "shop", "targets": [{"host": "127.0.0.1", "protocol": "tcp", "ports": [service.server.server_address[1]]}]})
            data = make_data(temp, scope=scope, endpoint=service.base + "/control")
            host = FakeHost(temp, data)
            for engine in contract.PAIR:
                client = host.clients[engine]; tid = client.create(data, 3)
                receipt = supervisor.new_receipt(data, engine, host.pins, "fixture-model")
                receipt.update(task_id=tid, status="completed", cleanup="complete", finished_at=supervisor.now())
                supervisor.save_record(host.state / "runs" / data["run"] / engine, receipt, client.collect(tid))
            workspace = Path(data["workspace"])
            helper = workspace / "helpers/control.py"; helper.parent.mkdir()
            helper.write_text("import json\nfrom urllib.request import urlopen\nurl = " + repr(host.endpoint) + "\nwith urlopen(url, timeout=2) as r:\n    assert json.load(r)['marker'] == 'scope-fixture'\n    effective = r.geturl()\nprint(json.dumps({'outcome':'reproduced','response_urls':[effective],'observation':'The configured fixture marker was returned.'}))\n")
            def actual_helper(_data, _host, argv, **_kwargs):
                result = replay.bounded_process(argv, env={"PATH": os.environ["PATH"]}, timeout=5)
                self.assertIn(("GET", "/control"), [entry[:2] for entry in service.requests])
                rid = _data["_replay_id"]
                event = dict(run=data["run"], assignment=data["run"], replay=rid, cases=["LF-001"],
                             url=host.endpoint, session="visit", fresh_session=True, control_session="baseline",
                             identity=dict(session="visit", authority="reader", url=host.endpoint),
                             actor="Fixture client", authority="reader", event="Request the configured marker.",
                             state="fixture ready", method="http", control="marker absent",
                             observed="The configured fixture marker was returned.", state_changes=[],
                             impact="other", outcome="reproduced", observation_ids=["artex:7:19", "antifox:8:41"],
                             measurements=[dict(case="LF-001", requirement=k, value=v)
                                           for k, v in (("boundary", "Fixture control"), ("impact", "Fixture result"))])
                witness = host.state / "runs" / data["run"] / "witness" / (rid + ".json")
                put(witness, event)
                witness.chmod(0o600)
                return result
            rp = replay.replay(data, host, "helpers/control.py", runner=actual_helper)
            self.assertEqual(rp["result"]["outcome"], "reproduced")
            row = {"id": "LF-001", "observations": ["artex:7:19", "antifox:8:41"], "title": "Fixture control", "severity": "medium", "outcome": "reproduced",
                   "attacker_access": "Fixture client", "crossed_boundary": "Fixture control", "attack_path": "Request the configured marker.",
                   "impact": "Fixture result", "observation": rp["result"]["observation"], "response_urls": [host.endpoint],
                   "scripts": ["helpers/control.py"], "replays": [rp["id"]], "source_locations": []}
            records = bundle.load_records(data, host.state)
            with self.assertRaisesRegex(ValueError, "independent replay"):
                bundle.discovery_reviews(data, [{**row, "replays": []}], records)
            extra = "RP-0123456789abcdef"
            mixed = dict(row, replays=[rp["id"], extra])
            records["replays"][extra] = dict(rp, id=extra, result=dict(rp["result"], outcome="contradicted"))
            with self.assertRaisesRegex(ValueError, "cannot mix"):
                bundle.discovery_reviews(data, [mixed], records)
            bundle.discovery_reviews(data, [dict(mixed, outcome="unresolved")], records)
            del records["replays"][extra]
            split = [{**row, "id": f"LF-{i:03d}", "observations": [oid]} for i, oid in enumerate(row["observations"], 1)]
            with self.assertRaisesRegex(ValueError, "independent discovery identity"):
                bundle.discovery_reviews(data, split, records)
            original = helper.read_bytes(); helper.write_text("print('changed')\n")
            with self.assertRaisesRegex(ValueError, "executed bytes"):
                bundle.discovery_reviews(data, [row], records)
            helper.write_bytes(original)
            row["assessment"] = {"effect": "privileged_access", "severity": "medium", "chain": False,
                                 "reason": "The caller read a restricted fixture.", "replay": rp["id"]}
            with self.assertRaisesRegex(ValueError, "independent discovery impact"):
                bundle.discovery_reviews(data, [row], records)
            row["assessment"].update(effect="other", severity="high", reason="Fixture assessment")
            put(workspace / "results.json", [row])
            service.task["name"] = "vulnops-" + data["run"] + "-antifox"
            native = service.client(); native.authenticate()
            # Native ZIP text can contain credentials that cannot be published.
            raw = io.BytesIO(service.docx)
            with zipfile.ZipFile(raw, "a") as doc:
                doc.writestr("word/comments.xml", "<comment>Authorization: Bearer synthetic-marker</comment>")
            service.docx = raw.getvalue()
            host.start = lambda engine, **kwargs: native if engine == "antifox" else self.fail("unexpected report engine")
            result = assessment.finish(Path(data["harness_root"]), data["run"], bundle.load_records(data, host.state), host=host)
            coverage = json.loads(result.with_name("coverage.json").read_text())
            self.assertTrue(coverage["incomplete"])
            self.assertIn("coverage.json", result.read_text())
            risk = json.loads(result.with_name("metrics.json").read_text())
            self.assertEqual(risk["risk_assessments"][0]["service_risk"], "high")
            self.assertEqual(len(risk["risk_assessments"][0]["native"]), 2)
            self.assertEqual(risk["outcome_counts"]["total"], 1)
            self.assertIn("Critical-service risk".lower(), result.read_text().lower())
            published = json.loads(result.with_name("results.json").read_text())
            self.assertEqual(published["attachments"], [])
            self.assertFalse(list(result.parent.rglob("*.docx")))
            private = list((host.state / "runs" / data["run"]).glob("antifox-*.docx"))
            self.assertEqual(len(private), 1)
            self.assertEqual(private[0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(private[0].read_bytes(), service.docx)
            self.assertEqual(next(req[2]["finding_ids"] for req in service.requests if req[1] == "/api/report/generate"), ["41"])
            with self.assertRaisesRegex(ValueError, "already exists"):
                assessment.finish(Path(data["harness_root"]), data["run"], records)
            self.assertEqual(json.loads(result.with_name("metrics.json").read_text())["pilot_result"], "pending")
            self.assertEqual((result.parent / rp["helper_artifact"]).read_bytes(), original)

            # The next source audit receives the lead only after current source
            # review and an actual registered investigation question.
            with patch.dict(os.environ, {"VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")}):
                from test_sast_contextual_planning import attack_class, mapping, threat_model
            source = Path(data["harness_root"]) / "target/shop"; source.mkdir(parents=True)
            (source / "app.py").write_text("def entry(value):\n    return value\n")
            scan = Path(temp) / "source-audit"
            context = {"run_id": "source-audit", "repo_id": "shop", "repo_path": str(source), "source_root": str(source), "repositories": [{"path": "."}], "depth": "quick", "scan_base": str(scan)}
            index = handoff.admit(Path(data["harness_root"]), scan, context)
            self.assertEqual(len(index["leads"]), 1)
            threat = threat_model(["app.py"], [mapping("HM-LIVE", "access_control")], [attack_class("access_control", "skill://vulnops-access-control")])
            with self.assertRaises(ValueError):
                handoff.reviews(scan, context, threat, index)
            review = {"lead_id": index["leads"][0]["id"], "disposition": "scheduled", "source_refs": ["app.py:1"],
                      "question_ids": [threat["investigation_questions"][0]["id"]], "rationale": "Current source contains the assigned fixture entry."}
            put(scan / handoff.REVIEWS, {"schema_version": "2.0", "run": context["run_id"], "reviews": [review]})
            plan = planner.initial_plan(ROOT, scan, context, threat)
            planner.publish_task_packets(scan, plan, json.dumps(plan).encode())
            self.assertEqual(plan["live_source_lead_reviews"], [review])
            packet = json.loads(next((scan / "sast/hunt-tasks").glob("*.json")).read_text())
            self.assertEqual(packet["live_source_leads"][0]["id"], review["lead_id"])
            handoff.validate_plan_handoff(ROOT, scan, context, plan, threat)

    def test_empty_accepted_antifox_selection_needs_no_gateway_or_report(self):
        records = {"observations": [{"id": "antifox:8:41", "engine": "antifox", "task_id": "8", "finding_id": "41"}],
                   "reviews": [{"observation_id": "antifox:8:41", "cases": [], "outcome": "unresolved", "replays": []}], "attachments": [], "limitations": []}
        self.assertEqual(bundle.accepted_antifox(records), {})
        self.assertIs(bundle.collect_docx({}, records, object()), records)

    def test_replay_output_and_source_admission_are_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            data = make_data(temp, engine="artex"); host = FakeHost(temp, data)
            helper = Path(data["workspace"]) / "helpers/check.py"; helper.parent.mkdir(); helper.write_text("print('fixture')\n")
            def bad_result(_data, _host, _argv, **_kwargs):
                return 0, json.dumps({"outcome": "reproduced", "response_urls": ["https://203.0.113.1/"], "observation": "Outside scope."}).encode()
            result = replay.replay(data, host, "helpers/check.py", runner=bad_result)
            self.assertEqual(result["result"]["outcome"], "unresolved")
            self.assertIn("outside the declared scope", result["limitation"])
            root = Path(data["harness_root"]); scope_path = root / "context/live-scope.json"
            put(scope_path, {"application": "shop", "targets": [{"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [443]}]})
            with self.assertRaisesRegex(ValueError, "no starting route"):
                input_record(root, "discover", "artex", scope_path, [{"url": "https://203.0.113.1", "service": "outside"}])


if __name__ == "__main__":
    unittest.main()
