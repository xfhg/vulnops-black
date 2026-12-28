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
from live_host import Host, command, prepare_artex
import live_strix
from live_replay import scoped_process
from live_bundle import publication_directory
from live_supervisor import ownership, recover_orphans


@unittest.skipUnless(platform.system() == "Linux" and os.environ.get("VULNOPS_LIVE_HOST_TEST") == "1",
                     "requires explicit VULNOPS_LIVE_HOST_TEST=1 on the installed Linux host")
class LiveEngineHost(unittest.TestCase):
    def test_artex_worker_dependencies_and_tunnel(self):
        # A local proxy inside a networkless worker. No live target or browser.
        worker = prepare_artex(Host().pins, "worker", offline=True)
        command(["docker", "run", "--rm", "--pull=never", "--network", "none",
                 "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                 "-e", "HTTP_PROXY=http://127.0.0.1:3128", worker["Id"], "python", "-B", "-c", """
import http.client, os, requests, shutil, socket, threading, urllib.request, websocket
from bs4 import BeautifulSoup
from http.server import BaseHTTPRequestHandler, HTTPServer
from playwright.sync_api import sync_playwright
assert os.geteuid() == 10001 and shutil.which("node") and shutil.which("chromium")
assert os.path.samefile(shutil.which("python"), shutil.which("python3"))
form = BeautifulSoup('<form><input name="field" value="sample"></form>', "html.parser")
assert form.select_one("form input[name=field]")["value"] == "sample"
url = "http://service.invalid:8080/path?q=1"
seen = []
class Proxy(BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append((self.path, self.headers["Host"]))
        self.send_response(200 if self.path == url else 403)
        self.end_headers()
    def do_CONNECT(self):
        seen.append(("CONNECT", self.path))
        self.send_response(200 if self.path == "service.invalid:8443" else 403)
        self.end_headers()
with HTTPServer(("127.0.0.1", 3128), Proxy) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    conn = http.client.HTTPConnection("service.invalid", 8080, timeout=3)
    conn.connect()
    conn.request("GET", "/path?q=1")
    assert conn.getresponse().status == 200
    conn.close()
    with urllib.request.urlopen(url, timeout=3) as response:
        assert response.status == 200
    assert requests.get(url, timeout=3).status_code == 200
    assert seen == [(url, "service.invalid:8080")] * 3
    try:
        conn.request("GET", "http://other.invalid/", headers={"Authorization": "test-only"})
    except http.client.InvalidURL:
        pass
    else:
        raise AssertionError("Cross-host request accepted")
    assert len(seen) == 3
    with socket.create_connection(("service.invalid", 8443), timeout=3):
        pass
    try:
        http.client.HTTPSConnection("service.invalid", 8444, timeout=3).connect()
    except OSError as exc:
        assert "403" in str(exc)
    else:
        raise AssertionError("Proxy refusal ignored")
    assert seen[-2:] == [("CONNECT", "service.invalid:8443"), ("CONNECT", "service.invalid:8444")]
    server.shutdown()
"""])

    def test_artex_executor_can_open_task_but_not_private_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = Host(state=Path(tmp))
            data = host.state / "artex/data"
            # An upgrade must repair a mount previously created under umask 077.
            data.mkdir(parents=True, mode=0o700)
            host.configure_files()
            leaf = data / "tasks/1/i1"
            leaf.mkdir(parents=True)
            for path in (data / "tasks", leaf.parent):
                path.chmod(0o755)
            os.chown(leaf, 0, 10001)
            leaf.chmod(0o2775)
            command(["docker", "run", "--rm", "--pull=never", "--network", "none",
                     "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                     "--user", "artex-exec", "-v", f"{data}:/app/data", "--entrypoint", "/bin/sh",
                     host.pins["artex"]["image"], "-ec",
                     "ls /app/data >/dev/null && test ! -w /app/data && "
                     "test ! -x /app/data/transcripts && test ! -x /app/data/traffic && "
                     "test ! -x /app/data/egress-audit && cd /app/data/tasks/1/i1 && "
                     "touch marker && test -f marker"])
            self.assertTrue((leaf / "marker").is_file())
            self.assertEqual(data.stat().st_mode & 0o777, 0o750)
            self.assertEqual(host.state.stat().st_mode & 0o777, 0o700)

    def test_strix_controller_isolated_version(self):
        host = Host()
        pin = host.pins["strix"]
        host.client("strix").health()
        with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
            work = Path(tmp)
            work.chmod(0o711)
            (work / "data").mkdir(mode=0o700)
            os.chown(work / "data", live_strix.UID, live_strix.UID)
            for item in ("api.sock", "hosts", "instructions"):
                (work / item).touch(mode=0o600)
                os.chown(work / item, live_strix.UID, live_strix.UID)
            live_strix.extract(host.state, pin, work / "strix")
            args = live_strix.controller_args(work, [])
            args.insert(args.index("bwrap") + 1, "--unshare-net")
            args[args.index("/strix", args.index("--chdir")) + 1:] = ["--version"]
            env = dict(PATH="/usr/bin:/bin", USER="vulnops-strix", HOME="/home", TMPDIR="/tmp", LANG="C.UTF-8",
                       STRIX_TELEMETRY="0", STRIX_NO_UPDATE_CHECK="1", LITELLM_LOCAL_MODEL_COST_MAP="True")
            result = command(args, env=env)
            self.assertIn(pin["version"].lstrip("v"), result.stdout)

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
                if self.path in ("/control", "/render"):
                    body = b"<html><head><title>unchanged</title></head><body>"
                    if self.path == "/render":
                        body += b"<script>document.title='independent-'+'marker'</script>"
                    body += b"</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class CountConnections(ThreadingHTTPServer):
            connections = 0

            def get_request(self):
                conn = super().get_request()
                self.connections += 1
                return conn

        listeners = [CountConnections((address, 0), Listener) for _ in range(3)]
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
            with ownership(data, recover=lambda previous: recover_orphans(host, previous)):
                code, output = scoped_process(data, host, ["python3", str(helper)])
            self.assertEqual(code, 0, output.decode(errors="replace"))
            self.assertEqual(json.loads(output), {"allowed": True, "excluded": True, "undeclared": True, "private_state_hidden": True, "capabilities": 0})
            # Exercise Chromium inside the scoped namespace with independent profile directories.
            probe = workspace / "browser.py"
            probe.write_text("""import json, subprocess, tempfile
def render(route):
    with tempfile.TemporaryDirectory() as profile:
        args = ["chromium", "--headless", "--no-sandbox", "--disable-dev-shm-usage",
                "--disable-background-networking", "--no-first-run", "--user-data-dir=" + profile,
                "--dump-dom", %r + route]
        page = subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        return b"<title>independent-marker</title>" in page
print(json.dumps([render("control"), render("render")]))
""" % data["endpoints"][0]["url"])
            os.chown(probe, owner.st_uid, owner.st_gid)
            with ownership(data, recover=lambda previous: recover_orphans(host, previous)):
                code, output = scoped_process(data, host, ["python3", str(probe)])
                self.assertFalse((host.state / "cleanup-pending.json").exists())
                self.assertFalse(command(["docker", "ps", "-aq", "--filter",
                                          "label=com.vulnops.live.run=" + data["run"]]).stdout.strip())
                final_rules = command(["nft", "list", "table", "inet", "vulnops_live"]).stdout
                self.assertNotIn(address + "/32", final_rules)
            self.assertEqual(code, 0, output.decode(errors="replace"))
            self.assertEqual(json.loads(output), [False, True])
            with ownership(data, recover=lambda previous: recover_orphans(host, previous)):
                # Trigger cancellation only after the actual helper entered the sandbox.
                started = workspace / "started"
                code, _ = scoped_process(data, host, ["python3", "-c",
                    "from pathlib import Path; import time; Path('started').touch(); time.sleep(10)"],
                    cancelled=started.exists)
                self.assertTrue(started.exists())
                self.assertEqual(code, 124)
                self.assertFalse((host.state / "cleanup-pending.json").exists())
                self.assertFalse(command(["docker", "ps", "-aq", "--filter",
                                          "label=com.vulnops.live.run=" + data["run"]]).stdout.strip())
                final_rules = command(["nft", "list", "table", "inet", "vulnops_live"]).stdout
                self.assertNotIn(address, final_rules)
                self.assertIn("counter packets", final_rules)
            self.assertFalse((ROOT / ".harness/scope-transport-write-denied").exists())
            self.assertGreater(listeners[0].connections, 0)
            self.assertEqual([server.connections for server in listeners[1:]], [0, 0])
            print("Listener connections (permitted, excluded, undeclared)", [s.connections for s in listeners],
                  "network", host.network_id, flush=True)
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
            # scoped_process closes access and removes its own probe under the lock.
            shutil.rmtree(working)
            for server in listeners:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    unittest.main()
