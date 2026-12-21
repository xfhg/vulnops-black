"""Opt-in BlackArch transport test against temporary listeners on this host."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from live_contract import compile_scope, config
from live_host import Host, command, compose_document
from live_replay import scoped_process
from live_bundle import publication_directory
from live_supervisor import ownership, recover_orphans


@unittest.skipUnless(platform.system() == "Linux" and os.environ.get("VULNOPS_LIVE_HOST_TEST") == "1",
                     "requires explicit VULNOPS_LIVE_HOST_TEST=1 on the installed Linux host")
class LiveEngineHost(unittest.TestCase):
    def test_decepticon_preserves_controller_history_after_worker_compaction(self):
        spec = compose_document()["services"]["decepticon"]
        python, flag, startup, *args = spec["command"]
        self.assertIn("--no-reload", args)
        # Execute the shipped startup code with a fake task in place of the API server.
        fixture = """
from types import SimpleNamespace
from langchain_core.runnables import RunnableLambda
from langchain_core.messages import AIMessage, convert_to_messages
import langgraph_cli.cli

def child(state):
    assert not private.intersection(state) and state["plan_revision"] == 5
    return {"messages": [AIMessage(content="evidence recorded")], "subagent_transcripts": {"test": []},
            "_summarization_event": {"cutoff_index": 489}, "_summarization_session_id": "worker"}

private = {"_summarization_event", "_summarization_session_id"}

def check():
    worker = {"name": "test", "description": "test", "runnable": RunnableLambda(child)}
    agent = middleware_slots._make_subagent(backend=None, subagents=[worker])
    parent = {"plan_revision": 5, "_summarization_event": {"cutoff_index": 25}, "_summarization_session_id": "parent"}
    runtime = SimpleNamespace(state=parent, tool_call_id="fixture", config={})
    result = agent.tools[0].func(description="fixture", subagent_type="test", runtime=runtime)
    assert not private.intersection(result.update)
    assert result.update["messages"] and "subagent_transcripts" in result.update
    budget = step_budget.StepBudgetMiddleware(total_steps=400)
    history = [AIMessage(content="previous")] * 400
    request = SimpleNamespace(state={"messages": history})
    assert "HARD STOP" in budget._budget_note(request)
    history.extend(convert_to_messages([{"role": "user", "content": "resume",
                                         "additional_kwargs": {"vulnops_resume": True}}]))
    assert budget._budget_note(request) is None and len(history) == 401
    history.extend([AIMessage(content="next")] * 318)
    assert budget._budget_note(request) is None
    history.append(HumanMessage(content="internal", additional_kwargs={"decepticon_internal": True}))
    assert "320 of 400" in budget._budget_note(request)
    history.extend([AIMessage(content="last")] * 80)
    assert "HARD STOP" in budget._budget_note(request) and len(history) == 800
    print("isolated")

langgraph_cli.cli.cli = check
"""
        result = command(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--cap-drop=ALL",
                          "-e", "LITELLM_LOCAL_MODEL_COST_MAP=True", "--entrypoint", python, spec["image"],
                          flag, fixture + startup])
        self.assertIn("isolated", result.stdout.splitlines())

    def test_scoped_host_transport_and_cleanup(self):
        self.assertEqual(os.geteuid(), 0, "run the host transport test through sudo")
        host = Host()
        owner = (ROOT / "work").stat()
        self.assertNotEqual(owner.st_uid, 0, "the operator must own work/")
        route = json.loads(command(["ip", "-j", "route", "get", "192.0.2.1"]).stdout)[0]
        address = route.get("prefsrc") or route.get("src")
        self.assertTrue(address, "cannot determine this host's local address")
        original_table = command(["nft", "-j", "list", "table", "inet", "openlab_operator_metadata"], check=False)

        class Listener(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                body = b"vulnops-scope-transport"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        listeners = [ThreadingHTTPServer((address, 0), Listener) for _ in range(3)]
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in listeners]
        for thread in threads:
            thread.start()
        # A root-run test must not create the operator's verification directory.
        working = Path(tempfile.mkdtemp(prefix="scope-transport-", dir=ROOT / "work"))
        workspace = working / "probes"
        workspace.mkdir()
        for directory in (working, workspace):
            os.chown(directory, owner.st_uid, owner.st_gid)
            directory.chmod(0o700)
        try:
            sentinel = working / "operator-private"
            sentinel.write_text("test-only")
            os.chown(sentinel, owner.st_uid, owner.st_gid)
            sentinel.chmod(0o600)
            published = working / "reports" / "first"
            with publication_directory(ROOT, published) as stage:
                (stage / "report.md").write_text("ok")
            for path in (published.parent, published, published / "report.md"):
                self.assertEqual(path.stat().st_uid, owner.st_uid)
            self.assertEqual(os.geteuid(), 0)
            ports = [server.server_address[1] for server in listeners]
            scope = compile_scope({"application": "vulnops-transport-check", "targets": [{"host": address, "protocol": "tcp", "ports": ports[:2]}],
                                   "exclusions": [{"host": address, "protocol": "tcp", "ports": [ports[1]]}]})
            data = {"schema_version": "2.0", "harness_root": str(ROOT), "mode": "verify", "engine": "direct", "application": scope["application"],
                    "run": working.name, "input": str(working / "input.json"), "workspace": str(workspace),
                    "output": str(ROOT / "scans" / scope["application"] / "live-verifications" / working.name),
                    "target": str(ROOT / "target"), "scope": scope, "live_config": config(),
                    "endpoints": [{"url": f"http://{address}:{ports[0]}/", "service": "owned-transport-check"}], "cases": [], "sources": {}, "limitations": []}
            (working / "input.json").write_text(json.dumps(data))
            helper = workspace / "check.py"
            helper.write_text("""import json, os, socket
from urllib.request import build_opener, ProxyHandler
http = build_opener(ProxyHandler({}))
urls = %r
with http.open(urls[0], timeout=3) as response:
    assert response.read() == b'vulnops-scope-transport'
for url in urls[1:]:
    try:
        http.open(url, timeout=0.6)
    except (OSError, TimeoutError):
        pass
    else:
        raise AssertionError('undeclared or excluded listener was reachable')
assert os.path.isfile(os.environ["VULNOPS_LIVE_INPUT"])
assert not os.path.exists(%r)
for name in ['/etc/vulnops-live/engines.env', '/var/lib/vulnops-live/compose.json', %r]:
    try:
        open(name, 'rb')
    except (FileNotFoundError, PermissionError):
        pass
    else:
        raise AssertionError('private engine state was readable')
try:
    open(%r, 'w')
except OSError:
    pass
else:
    raise AssertionError('harness state was writable')
with open('/proc/self/status') as status:
    caps = next(line.split()[1] for line in status if line.startswith('CapEff:'))
assert int(caps, 16) == 0
print(json.dumps({'allowed': True, 'excluded': True, 'undeclared': True, 'private_state_hidden': True, 'capabilities': 0}))
""" % ([f"http://{address}:{port}/" for port in ports], str(ROOT / ".harness"), str(sentinel),
       str(ROOT / ".harness/scope-transport-write-denied")))
            os.chown(helper, owner.st_uid, owner.st_gid)
            with ownership(data, recover=lambda previous: recover_orphans(host, previous), lease_seconds=120):
                code, output = scoped_process(data, host, ["python3", str(helper)], timeout=30)
            self.assertEqual(code, 0, output.decode(errors="replace"))
            self.assertEqual(json.loads(output), {"allowed": True, "excluded": True, "undeclared": True, "private_state_hidden": True, "capabilities": 0})
            self.assertFalse((ROOT / ".harness/scope-transport-write-denied").exists())
            self.assertFalse(command(["docker", "ps", "-aq", "--filter", "label=com.vulnops.live.probe=true"]).stdout.strip())
            final_rules = command(["nft", "list", "table", "inet", "vulnops_live"]).stdout
            self.assertNotIn(address + "/32", final_rules)
            if original_table.returncode == 0:
                after = command(["nft", "-j", "list", "table", "inet", "openlab_operator_metadata"]).stdout
                def stable(raw):
                    def remove_counters(value):
                        if isinstance(value, dict):
                            return {k: remove_counters(v) for k, v in value.items() if k not in {"packets", "bytes", "handle"}}
                        return [remove_counters(v) for v in value] if isinstance(value, list) else value
                    return remove_counters(json.loads(raw))
                self.assertEqual(stable(original_table.stdout), stable(after))
        finally:
            host.firewall()
            host.remove_probes()
            shutil.rmtree(working)
            for server in listeners:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    unittest.main()
