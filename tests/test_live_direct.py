"""Exercise an ordinary direct verification through a real helper and publication."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import unittest
from unittest.mock import patch

import test_live_verification as fixtures


class Listener(BaseHTTPRequestHandler):
    def do_GET(self):
        # A synthetic service checks login, then neglects to check the order owner.
        if self.path != "/api" or self.headers.get("X-Test-User") != "peer":
            self.send_error(403)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"order belonging to owner")

    def log_message(self, *args):
        pass


@unittest.skipUnless(sys.platform == "linux" and shutil.which("bwrap")
                     and os.environ.get("VULNOPS_LIVE_HOST_TEST") == "1", "requires live Linux operator")
class DirectTransport(unittest.TestCase):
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
        original = {p: p.read_bytes() for p in fixture.runs.rglob("*") if p.is_file()}
        with patch.dict(os.environ, {"VULNOPS_APPLICATION_NAME": ""}):
            run = live.prepare(fixture.root, case_id="audit:F-001")
        workspace = Path(run["workspace"])
        plan = workspace / "investigation-plan.json"
        value = json.loads(plan.read_text())
        investigation, = value["investigations"]
        investigation.update(environment="http", environment_reason="Read another user's order")
        conditions = dict(access="peer", identity="owner", state="other order",
                          boundary="peer read", capability="read", consequence="order disclosed")
        for item in investigation["requirements"]:
            item["expected"] = conditions[item["property"]]
        fixtures.put(plan, value)
        helper = workspace / "helpers/read.py"
        helper.parent.mkdir()
        helper.write_text(f"""import http.client, json
def request(headers):
    client = http.client.HTTPConnection('127.0.0.1', {service.server_port}, timeout=5)
    client.request('GET', '/api', headers=headers)
    reply = client.getresponse()
    result = reply.status, reply.read()
    client.close()
    return result
control = request({{}})[0]
status, body = request({{'X-Test-User':'peer'}})
assert control == 403 and status == 200 and body == b'order belonging to owner'
descriptions = {conditions!r}
checks = [dict(case='audit:F-001', requirement=rid, value=descriptions[prop],
               evidence=f'Anonymous {{control}}, peer {{status}}, {{body.decode()}}')
          for rid, prop in {[(r["id"], r["property"]) for r in investigation["requirements"]]!r}]
observation = dict(method='http', fresh_session=True, observed=body.decode(), checks=checks,
                   control=str(control), state_changes=[], impact='other')
print(json.dumps(dict(outcome='reproduced', response_urls=[{url!r}], observation=json.dumps(observation))))
""")
        name = "helpers/read.py"
        receipt = live.direct_action(fixture.root, run["run"], "replay", name)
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
