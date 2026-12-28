"""Exercise an ordinary direct verification through a real helper and publication."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import errno
import json
import os
import re
import secrets
from pathlib import Path
import shutil
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

import test_live_verification as fixtures


class Listener(BaseHTTPRequestHandler):
    def do_GET(self):
        # Issue a server-side identity after the negative control. The caller
        # can neither choose the authority nor use a header as a filesystem path.
        rid = self.headers.get("X-Lab-Replay", "")
        if self.path != "/api" or not re.fullmatch(r"RP-[0-9a-f]{16}", rid):
            self.send_error(400)
            return
        if not self.headers.get("X-Test-Session"):
            self.server.session = (rid, secrets.token_hex(16))
            self.send_response(403)
            self.send_header("X-Test-Session", self.server.session[1])
            self.end_headers()
            return
        if self.server.session != (rid, self.headers["X-Test-Session"]):
            self.send_error(403)
            return
        self.server.session = None
        url = f"http://127.0.0.1:{self.server.server_port}/api"
        event = dict(run=self.server.run, assignment=self.server.run, replay=rid, cases=["audit:F-001"],
                     url=url, session="peer-visit", fresh_session=True,
                     control_session="anonymous", actor="peer", authority="peer", event="requests an order",
                     identity=dict(session="peer-visit", authority="peer", url=url),
                     measurements=[dict(case="audit:F-001", requirement="R" + str(i), value=value)
                                   for i, value in enumerate(("peer", "peer", "other order", "peer read",
                                                              "read", "order disclosed"), 1)],
                     method="http", state="other order", control="403", observed="order belonging to owner",
                     state_changes=[], impact="other")
        target = self.server.witness / (rid + ".json")
        with target.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(event, stream)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"order belonging to owner")

    def log_message(self, *args):
        pass


@unittest.skipUnless(sys.platform == "linux" and shutil.which("bwrap")
                     and os.environ.get("VULNOPS_LIVE_HOST_TEST") == "1", "requires live Linux operator")
class DirectTransport(unittest.TestCase):
    def test_shell_obeys_run_lock_and_cancellation(self):
        for full in (False, True):
            with self.subTest(full=full):
                self.check_running_shell(full)

    def check_running_shell(self, full):
        fixture = fixtures.LiveVerification()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        live = fixtures.live
        (fixture.root / "scripts").mkdir(exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[1] / "scripts/redact-output.py",
                        fixture.root / "scripts/redact-output.py")
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            run = live.prepare(fixture.root, case_id="audit:F-001")
        workspace = Path(run["workspace"])
        owner = fixture.root, run["run"]
        with ThreadPoolExecutor(max_workers=1) as pool:
            shell = pool.submit(live.direct_action, *owner, "shell", cwd=workspace,
                                command="touch ready && sleep 20 && touch late")
            try:
                limit = time.monotonic() + 6
                while not (workspace / "ready").exists() and time.monotonic() < limit and not shell.done():
                    time.sleep(0.05)
                self.assertTrue((workspace / "ready").exists())
                with self.assertRaisesRegex(RuntimeError, "live engine is busy"):
                    live.direct_action(*owner, "shell", cwd=workspace, command="touch raced")
                with self.assertRaisesRegex(RuntimeError, "live engine is busy"):
                    live.finish(*owner)
                self.assertFalse(Path(run["output"]).exists())
            finally:
                if full:
                    with patch("live_assignments.atomic_json", side_effect=OSError(errno.ENOSPC, "disk full")), \
                            self.assertRaisesRegex(OSError, "disk full"):
                        live.direct_action(*owner, "cancel")
                else:
                    live.direct_action(*owner, "cancel")
            self.assertEqual(shell.result(timeout=5), 124)
        with self.assertRaises(InterruptedError):
            live.direct_action(*owner, "shell", cwd=workspace, command="touch raced")
        self.assertFalse((workspace / "late").exists())
        self.assertFalse((workspace / "raced").exists())

    def test_operator_replay_and_publication(self):
        fixture = fixtures.LiveVerification()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        service = ThreadingHTTPServer(("127.0.0.1", 0), Listener)
        self.addCleanup(service.server_close)
        threading.Thread(target=service.serve_forever, daemon=True).start()
        self.addCleanup(service.shutdown)
        url = f"http://127.0.0.1:{service.server_port}/api"
        fixtures.put(fixture.config, {"endpoints": [{"url": url, "repo": "shop"}]})
        live = fixtures.live
        fixtures.bundle(fixture.audit, "audit", [dict(id="F-001", title="Private order",
                        status="needs_environment", severity="high",
                        attack_summary="A peer requests an order belonging to a different owner.")])
        original = {p: p.read_bytes() for p in fixture.runs.rglob("*") if p.is_file()}
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            run = live.prepare(fixture.root, case_id="audit:F-001")
        workspace = Path(run["workspace"])
        service.run, service.session = run["run"], None
        service.witness = workspace.parent / "authority" / "runs" / run["run"] / "witness"
        plan = workspace / "investigation-plan.json"
        value = json.loads(plan.read_text())
        investigation, = value["investigations"]
        investigation.update(environment="http", environment_reason="Read another user's order")
        investigation["paths"] = [dict(id="read", sources=["case/attack_summary"],
                                       actor="peer", authority="peer", event="requests an order", requires=[])]
        conditions = dict(access="peer", identity="peer", state="other order",
                          boundary="peer read", capability="read", consequence="order disclosed")
        for item in investigation["requirements"]:
            item["expected"] = conditions[item["property"]]
        fixtures.put(plan, value)
        helper = workspace / "helpers/read.py"
        helper.parent.mkdir()
        canary = fixture.root / "private-home"
        canary.mkdir()
        (canary / "secret").write_text("private fixture")
        helper.write_text(f"""import http.client, json, os
assert "PRIVATE_CANARY" not in os.environ and "VULNOPS_LIVE_HOST_HOME" not in os.environ
assert os.environ["HOME"] == "/tmp/live-home"
assert not os.path.exists({str(canary / "secret")!r}) and not os.path.exists("/dev/disk")
assert not os.path.exists({str(fixture.audit)!r})
try:
    open({str(canary / "write")!r}, "w")
except OSError:
    pass
else:
    raise AssertionError("writable host home")
def request(headers):
    headers['X-Lab-Replay'] = os.environ['VULNOPS_REPLAY_ID']
    client = http.client.HTTPConnection('127.0.0.1', {service.server_port}, timeout=5)
    client.request('GET', '/api', headers=headers)
    reply = client.getresponse()
    result = reply.status, reply.read(), reply.getheader("X-Test-Session")
    client.close()
    return result
control, _, session = request({{}})
status, body, _ = request({{'X-Test-Session':session}})
assert control == 403 and status == 200 and body == b'order belonging to owner'
descriptions = {conditions!r}
checks = [dict(case='audit:F-001', requirement=rid, value=descriptions[prop],
               evidence=f'Anonymous {{control}}, peer {{status}}, {{body.decode()}}')
          for rid, prop in {[(r["id"], r["property"]) for r in investigation["requirements"]]!r}]
observation = dict(method='http', fresh_session=True, observed=body.decode(), checks=checks, path='read', session='peer-visit',
                   control=str(control), state_changes=[], impact='other')
print(json.dumps(dict(outcome='reproduced', response_urls=[{url!r}], observation=json.dumps(observation))))
""")
        name = "helpers/read.py"
        with patch.dict(os.environ, {"PRIVATE_CANARY": "secret", "VULNOPS_LIVE_HOST_HOME": str(canary)}):
            receipt = live.direct_action(fixture.root, run["run"], "replay", name)
        self.assertFalse((canary / "write").exists())
        self.assertEqual(receipt["limitation"], "")
        self.assertEqual(receipt["exit_code"], 0)
        row = dict(cases=["audit:F-001"], outcome="reproduced", scripts=[name], replays=[receipt["id"]],
                   attack_path="Peer requests an order.", observation="Peer read the owner's record.",
                   response_urls=[url], assessment=dict(replay=receipt["id"], severity="medium",
                   reason="One cross-owner disclosure", effect="other", chain=False))
        fixtures.put(workspace / "results.json", [row])
        output = live.finish(fixture.root, run["run"]).parent
        metrics = json.loads((output / "metrics.json").read_text())
        self.assertEqual(metrics["covered_requirements"], len(conditions))
        self.assertEqual(metrics["outcome_counts"]["reproduced"], 1)
        self.assertEqual(metrics["assignments"], 1)
        self.assertEqual(json.loads((output / "engine-runs.json").read_text())["receipts"], [])
        self.assertEqual((output / receipt["helper_artifact"]).read_bytes(), helper.read_bytes())
        self.assertEqual(original, {p: p.read_bytes() for p in fixture.runs.rglob("*") if p.is_file()})
        with self.assertRaisesRegex(ValueError, "already exists"):
            live.finish(fixture.root, run["run"])
