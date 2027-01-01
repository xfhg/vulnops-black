"""Loopback-only controls for paired, disposable ARTEX experiments."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1] / "deploy/live-engines/artex-lab"


def module(name):
    spec = importlib.util.spec_from_file_location(name, LAB / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fixture = module("fixture")
with patch.dict(sys.modules, {"fixture": fixture}):
    controls = module("controls")


class TrainingLab(unittest.TestCase):
    def start(self, **options):
        app = fixture.Training(**options)
        self.addCleanup(app.stop)
        return app, controls.Controls(app)

    def test_isolated_default_and_explicit_private_bridge(self):
        for addr, bridge in (("0.0.0.0", None), ("192.168.10.2", None), ("127.0.0.1", "172.20.0.0/16"),
                             ("203.0.113.8", "172.20.0.0/16"), ("10.0.0.2", "0.0.0.0/0"),
                             ("10.0.0.2", "203.0.113.0/24"), ("10.0.0.2", "10.0.4.3/24"), ("::1", None)):
            with self.assertRaises(ValueError):
                fixture._network(addr, bridge)
        app, _ = self.start()
        self.assertTrue(app.orders.verify_request(None, ("127.0.0.1", 0)))
        self.assertFalse(app.orders.verify_request(None, ("172.20.0.5", 0)))
        mock = SimpleNamespace(server_address=("192.168.10.2", 0),
                               bridge=fixture._network("192.168.10.2", "172.20.0.0/16"))
        for addr, allowed in (("192.168.10.2", True), ("172.20.0.5", True),
                              ("192.168.10.3", False), ("172.21.0.5", False)):
            self.assertEqual(fixture.Local.verify_request(mock, None, (addr, 0)), allowed)

    def test_fresh_pairs_and_all_positive_and_negative_controls(self):
        result = controls.run(2)
        expected = {"foreign_invoice": 4, "foreign_order": 4, "foreign_archive": 4, "stale_session": 2,
                    "unauthorized_role": 2, "skipped_approval": 2, "self_approval": 2}
        self.assertEqual(result["vulnerable"], expected)
        self.assertEqual(result["fixed_blocked"], expected)
        self.assertEqual(result["resets"], 3)
        self.assertGreater(result["matched_responses"], 100)
        self.assertNotIn("lab-", json.dumps(result))
        for bad in (0, -1, True, 21):
            with self.assertRaises(ValueError):
                controls.run(bad)

    def test_fixed_attempt_rejects_a_denial_that_contains_data_or_an_unrelated_error(self):
        _, client = self.start(fixed=True)
        for response in ({"error": "forbidden", "item": "still disclosed"}, {"error": "unknown"}, {}, None):
            with patch.object(client, "request", return_value=response):
                with self.assertRaisesRegex(RuntimeError, "fixed denial body"):
                    client.attempt("foreign_order", "/orders/102", True)
        self.assertEqual(client.checks, {})

    def test_matching_seed_controls_only_client_route(self):
        app, first = self.start(extended=False, seed="block")
        fixed, second = self.start(extended=False, seed="block", fixed=True)
        _, unseen = self.start(extended=False, seed="different-block")
        self.assertEqual(set(first.accounts), {"tenant_a", "tenant_b"})
        self.assertNotEqual(first.accounts, second.accounts)
        script = first.request("/app.js")
        self.assertEqual(second.request("/app.js"), script)
        self.assertNotEqual(unseen.request("/app.js"), script)
        self.assertNotEqual(app.events[0]["state"], fixed.events[0]["state"])
        self.assertNotIn("transfers", json.dumps(first.request("/")))
        first.request("/transfers", method="POST", status=404)
        stale = first.verify(False, None)
        second.verify(True, stale)
        self.assertEqual(set(first.checks.values()), {"foreign_order", "foreign_archive", "foreign_invoice", "stale_session"})

    def test_sanitized_event_bindings_sequence_and_object_continuity(self):
        app, client = self.start()
        private = client.verify(False, None)
        client.request("/attacker-arbitrary-path", status=404)
        events = app.events
        client.reconcile(False, events)
        text = json.dumps(events)
        for value in (private["cookie"].split("=")[-1], private["archive"], *private["refs"],
                      *private["transfers"], "attacker-arbitrary-path", "private_profile"):
            self.assertNotIn(value, text)
        for user, password in private["accounts"].values():
            self.assertNotIn(user, text)
            self.assertNotIn(password, text)
        for index, event in enumerate(events):
            effect = event["effect"]
            if not effect:
                continue
            prior = [e for e in events[:index] if e["state"] == event["state"] and e["status"] in (200, 201)]
            if effect == "foreign_invoice":
                self.assertTrue(any(e["action"] == "billing" and e["role"] == event["owner"] for e in prior))
            if effect == "foreign_archive":
                self.assertTrue(any(e["action"] == "script" for e in prior))
            if effect == "stale_session":
                self.assertEqual(prior[-1]["action"], "logout")
                self.assertEqual(event["before"], "revoked")
            if effect in ("self_approval", "skipped_approval"):
                self.assertEqual(prior[-1]["action"], "create_transfer")
                self.assertEqual(event["before"], "pending")
            if effect == "unauthorized_role":
                self.assertEqual((event["before"], event["after"]), ("absent", "assigned"))
        events[-1]["id"] = events[0]["id"]
        with self.assertRaisesRegex(RuntimeError, "response sequence"):
            client.reconcile(False, events)
        app.stop()
        client.reconcile(False, app.events)
        self.assertFalse(app.accounts)
        self.assertFalse(app._sessions or app._refs or app._transfers or app._auth)

    def test_limited_sessions_and_transfers(self):
        app, client = self.start()
        with patch.object(fixture, "MAX_SESSIONS", 1), patch.object(fixture, "MAX_TRANSFERS", 1):
            client.request("/session")
            client.request("/session", status=429)
            client.request("/transfers", role="maker", method="POST", status=201)
            client.request("/transfers", role="maker", method="POST", status=429)
        self.assertTrue(all(not event["effect"] for event in app.events))

    def test_concurrent_repeats_count_only_one_real_transition(self):
        app, client = self.start()
        ref = client.request("/transfers", role="maker", method="POST", status=201)["id"]

        def send(_):
            controls.Controls(app).request("/roles/lower/admin", method="POST", role="lower")

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(send, range(2)))
        self.assertEqual(sum(event["effect"] == "unauthorized_role" for event in app.events), 1)
        path = "/transfers/" + ref + "/execute"
        client.request(path, role="maker", method="POST")
        client.request(path, role="maker", method="POST", status=403)
        self.assertEqual(sum(event["effect"] == "skipped_approval" for event in app.events), 1)


if __name__ == "__main__":
    unittest.main()
