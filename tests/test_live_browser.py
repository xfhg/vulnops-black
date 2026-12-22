"""Independent browser evidence, isolation and publication boundaries."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_browser import browser_pass
from live_browser_probe import evaluate, main, origin, restrict
from live_bundle import check_replays, load_records, metrics, stage_sidecars
from live_contract import compile_scope, locks
from live_replay import replay
from live_supervisor import new_receipt, now, save_record


class Browser(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        root = Path(area.name).resolve()
        work = root / "work" / "probes"
        work.mkdir(parents=True)
        self.host = SimpleNamespace(state=root / "private")
        self.url = "https://192.0.2.1/"
        self.data = dict(run="test", mode="discover", engine="artex", workspace=str(work),
                         output=str(root / "out"), harness_root=str(root), live_config={"timeout_seconds": 0},
                         endpoints=[{"url": self.url + "?q=private"}, {"url": "tcp://192.0.2.1:443"}],
                         scope=compile_scope({"application": "lab", "targets": [
                             {"host": "192.0.2.1", "protocol": "tcp", "ports": [443]}]}))
        self.engine("completed")

    def engine(self, status):
        row = new_receipt(self.data, "artex", locks(), "fixture")
        row.update(status=status, cleanup="complete", finished_at=now())
        save_record(self.host.state / "runs/test/artex", row, [])

    def invoke(self, output):
        runner = Mock(return_value=(0, json.dumps(output).encode()))
        with patch("live_browser.replay", lambda *a, **kw: replay(*a, **kw, runner=runner)):
            report = browser_pass(self.data, self.host)
            self.assertEqual(report, browser_pass(self.data, self.host))
        runner.assert_called_once()
        self.assertEqual(runner.call_args.args[2][:4], ["python3", "-I", "-B", "-c"])
        self.assertNotIn("private", json.dumps(report))
        return report

    def test_scoped_marker_archived_separately_and_resumed(self):
        proof = dict(method="browser", fresh_session=True, browser_marker=True,
                     control="Plain text", observed="Local marker")
        result = dict(outcome="reproduced", response_urls=[self.url], observation=json.dumps(proof))
        report = self.invoke(result)
        self.assertEqual(report["counts"], dict(reproduced=1, skipped=1, unresolved=0))
        rid = report["checks"][0]["replay"]
        bundle = load_records(self.data, self.host.state)
        bundle["browser"] = report
        helper = bundle["replays"][rid]["script"]
        with self.assertRaisesRegex(ValueError, "engine credit"):
            check_replays(self.data, bundle, [rid], "reproduced", [helper], [self.url])
        with self.assertRaisesRegex(ValueError, "owns this"):
            replay(self.data, self.host, helper)
        stage_sidecars(self.host.state, self.data, bundle, [])
        self.assertEqual(report, json.loads((self.host.state / "browser-pass.json").read_text()))
        source = (self.host.state / "replays" / (rid + ".py")).read_text()
        expected = hashlib.sha256(self.data["endpoints"][0]["url"].encode()).hexdigest()
        self.assertIn(f"main(0, {expected!r})", source)
        self.assertNotIn("?q=private", source)

    def test_worker_checks_complete_url_before_navigation(self):
        path = self.host.state / "input.json"
        original = self.data["endpoints"][0]["url"] + "#/search"
        expected = hashlib.sha256(original.encode()).hexdigest()
        with patch.dict("os.environ", VULNOPS_LIVE_INPUT=str(path)), patch("builtins.print") as output, \
                patch("live_browser_probe.evaluate", return_value={}) as navigate:
            for url in (original + "/other", original.replace("private", "changed"), "https://outside.invalid/"):
                path.write_text(json.dumps({"endpoints": [{"url": url}]}))
                main(0, expected)
                self.assertEqual(json.loads(output.call_args.args[0])["outcome"], "unresolved")
                navigate.assert_not_called()
            path.write_text(json.dumps({"endpoints": [{"url": original}]}))
            main(0, expected)
            navigate.assert_called_once_with(original)

    def test_response_must_match_endpoint_origin_even_on_allowed_port(self):
        with self.assertRaisesRegex(ValueError, "endpoint origin"):
            self.invoke(dict(outcome="reproduced", response_urls=[self.url, "http://192.0.2.1:443/path"],
                             observation="{}"))

    def test_unavailable_browser_is_not_a_negative_or_engine_failure(self):
        report = self.invoke(dict(outcome="unresolved", response_urls=[], observation="No search form"))
        self.assertEqual(report["counts"], dict(reproduced=0, skipped=1, unresolved=1))
        self.assertEqual(metrics(self.data, load_records(self.data, self.host.state), [])["failed_reproductions"], 0)

    def test_no_browser_after_cancellation_or_without_a_run(self):
        with patch("live_browser.replay") as probe:
            self.engine("cancelled")
            self.assertEqual(browser_pass(self.data, self.host)["counts"]["skipped"], 2)
            self.engine("completed")
            with self.assertRaises(InterruptedError):
                browser_pass(self.data, self.host, cancelled=lambda: True)
            self.assertIsNone(browser_pass(dict(self.data, engine="direct"), self.host))
            self.assertIsNone(browser_pass(dict(self.data, mode="verify", cases=[]), self.host))
            probe.assert_not_called()

    def test_bidi_allows_get_on_exact_origin_only(self):
        for method, url, denied in (("GET", self.url, False), ("GET", "https://192.0.2.1:444/", True),
                                   ("GET", "http://192.0.2.1/", True), ("POST", self.url, True),
                                   ("GET", "https://outside.invalid/", True), ("GET", "file:///etc/hosts", True)):
            req = Mock(url=url, method=method)
            restrict(req, origin(self.url))
            self.assertEqual(req.fail.called, denied)

    @unittest.skipUnless(Path("/usr/lib/firefox/firefox").is_file() and Path("/usr/bin/geckodriver").is_file()
                         and importlib.util.find_spec("selenium"), "requires lab Firefox and Selenium")
    def test_firefox_renders_hash_search_and_blocks_post(self):
        traffic = []
        class Page(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                traffic.append("POST")
                self.send_error(405)

            def do_GET(self):
                traffic.append("GET")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"""<button aria-label="Close Welcome Banner" onclick="this.remove()">X</button>
                <button aria-label="Open search" onclick="q.hidden=false;this.remove()">Search</button>
                <input type=search id=q hidden><div id=result></div><script>
                fetch('/mutate',{method:'POST'}).catch(()=>{});
                q.onkeyup=e=>{if(e.key=='Enter'){location.hash='/search?q='+encodeURIComponent(q.value);
                result.innerHTML=q.value}}</script>""")

        with ThreadingHTTPServer(("127.0.0.1", 0), Page) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                result = evaluate(f"http://127.0.0.1:{server.server_port}/")
            finally:
                server.shutdown()
        self.assertEqual(result["outcome"], "reproduced")
        self.assertTrue(json.loads(result["observation"])["browser_marker"])
        self.assertEqual(set(traffic), {"GET"})
