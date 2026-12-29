"""An HTTP status check must be cheaper and narrower than an investigation."""
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import live_check
from live_contract import allowed_addresses, compile_scope


class EndpointCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "context").mkdir()
        self.calls = []
        calls = self.calls

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                calls.append((self.path, self.headers["Host"], self.headers.get("Authorization")))
                self.send_response(302 if self.path.startswith("/redirect") else 200)
                self.send_header("Location", "/private")
                self.send_header("Set-Cookie", "session=do-not-show")
                self.end_headers()
                self.wfile.write(b"private response content")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.port = server.server_port
        self.origin = f"http://127.0.0.1:{self.port}"
        self.block = {"host": "127.0.0.1", "protocol": "tcp", "ports": [self.port]}

    def check(self, *urls, exclusions=None):
        value = {"endpoints": [{"service": "fixture", "url": url} for url in urls]}
        if exclusions:
            value["exclusions"] = exclusions
        (self.root / "context/target.json").write_text(json.dumps(value))
        output = io.StringIO()
        with redirect_stdout(output):
            ok = live_check.check(self.root)
        return ok, output.getvalue()

    def test_exact_get_no_proxy_no_redirect_no_response_data(self):
        with patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}):
            ok, text = self.check(self.origin + "/health")
            self.assertTrue(ok)
            self.assertIn("HTTP 200", text)
            ok, other = self.check(self.origin + "/redirect?item=abc")
        self.assertFalse(ok)
        self.assertIn("HTTP 302", other)
        self.assertEqual(self.calls, [(path, f"127.0.0.1:{self.port}", None)
                                      for path in ["/health", "/redirect?item=abc"]])
        for token in ("private", "do-not-show", "abc", "127.0.0.1"):
            self.assertNotIn(token, text + other)
        self.assertFalse((self.root / "work").exists())
        self.assertFalse((self.root / "scans").exists())

    def test_exclusions_legacy_ports_metadata_and_non_http_never_connect(self):
        with patch("live_check.status", side_effect=AssertionError("unexpected network request")):
            ok, text = self.check(self.origin, "http://169.254.169.254", "http://[::ffff:a9fe:a9fe]",
                                  "tcp://127.0.0.1:22", exclusions=[self.block])
            self.assertFalse(ok)
            self.assertEqual(text.count("blocked"), 3)
            self.assertIn("skipped", text)
            (self.root / "context/live-scope.json").write_text(json.dumps({
                "application": "fixture", "targets": [{**self.block, "ports": [1]}]}))
            self.assertFalse(self.check(self.origin)[0])

    def test_pins_hostname_and_never_reresolves_on_connect(self):
        url = f"http://lab.example:{self.port}/status"
        scope = compile_scope({"application": "fixture", "targets": [{**self.block, "host": "lab.example"}]},
                              resolver=lambda _: ["127.0.0.1"])
        with patch("live_check.load_scope", return_value=scope), patch(
                "live_check.socket.create_connection", wraps=socket.create_connection) as connect:
            ok, _ = self.check(url)
        self.assertTrue(ok)
        self.assertEqual(connect.call_args.args[0], ("127.0.0.1", self.port))
        self.assertEqual(self.calls, [("/status", f"lab.example:{self.port}", None)])
        scope = compile_scope({"application": "fixture", "targets": [
            {"cidr": "127.0.0.0/8", "protocol": "tcp", "ports": [self.port]}]})
        self.assertFalse(allowed_addresses(scope, url, lambda _: ["127.0.0.1", "192.0.2.1"]))

    def test_one_bad_name_does_not_prevent_other_checks(self):
        original = socket.getaddrinfo
        def resolver(host, *args, **kwargs):
            if host == "offline.invalid":
                raise socket.gaierror("offline")
            self.assertNotEqual(host, "skip.invalid")
            return original(host, *args, **kwargs)
        with patch.object(socket, "getaddrinfo", side_effect=resolver):
            ok, text = self.check("http://offline.invalid", "tcp://skip.invalid:6379", self.origin)
            self.assertFalse(ok)
            for result in ("blocked", "skipped", "HTTP 200"):
                self.assertIn(result, text)
            with self.assertRaises((ValueError, socket.gaierror)):
                self.check(self.origin, exclusions=[{**self.block, "host": "offline.invalid"}])
        self.assertEqual(len(self.calls), 1)

    def test_no_credentials_or_server_error_text(self):
        with self.assertRaises(ValueError):
            self.check("http://operator:password@127.0.0.1")
        with patch("live_check.status", side_effect=TimeoutError("secret details")):
            ok, text = self.check(self.origin)
        self.assertFalse(ok)
        self.assertIn("TimeoutError", text)
        self.assertNotIn("secret", text)
        self.assertFalse(self.calls)
