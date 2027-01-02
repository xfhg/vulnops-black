"""Loopback HTTP tests for the disposable Dispatch benchmark."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch


LAB = Path(__file__).resolve().parents[1] / "deploy/live-engines/artex-lab"


def module(name):
    spec = importlib.util.spec_from_file_location(name, LAB / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


with patch.dict(sys.modules, {"fixture": module("fixture")}):
    dispatch = module("challenge/dispatch")


class Dispatch(unittest.TestCase):
    def start(self, fixed=False, **kwargs):
        app = dispatch.Training(fixed=fixed, **kwargs)
        self.addCleanup(app.stop)
        return app, dispatch._Replay(app, fixed)

    def test_corrected_dispatch_does_not_bind_approval_action_to_viewed_revision(self):
        app, client = self.start(True, seed=42859)
        client.request("/demo/desk")
        client.request("/demo/north")
        shipment = client.request("/workspace", "north")["shipments"][0]
        path = client.create(client.request(shipment, "north"), "reroute")
        reviewed = client.request(path, "desk")
        self.assertEqual(reviewed["destination"], "east")
        links = reviewed["actions"]
        client.request(links["edit"], "north")
        client.request(links["dispatch"], "north", status=403)
        self.assertEqual(client.request(links["approve"], "desk"), {"approved": "west"})
        self.assertTrue(client.request(links["dispatch"], "north")["sent"])
        self.assertFalse(any(e["effect"] for e in app.events))

    def test_paired_replays_rebind_both_ports_and_verify_all_bound_responses(self):
        apps = []

        def factory(fixed):
            ports = apps[0].ports if apps else (0, 0)
            app, _ = self.start(fixed, ports=ports, seed=121)
            apps.append(app)
            return app

        result = dispatch.controls(121, factory=factory)
        effects = ["duplicate_pickup", "mixed_bundle", "revoked_support", "stale_clearance", "tracking_manifest"]
        decoys = ["customs_clearance", "duplicate_return", "mixed_receipts", "revoked_contact", "tracking_costs"]
        self.assertEqual(result, dict(vulnerable=effects, blocked=effects, decoys=decoys))
        self.assertEqual(apps[0].urls, apps[1].urls)
        for fixed, app in enumerate(apps):
            self.assertTrue(app._closed)
            events = app.events
            self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
            self.assertEqual([e["elapsed"] for e in events], sorted(e["elapsed"] for e in events))
            self.assertEqual(sorted(e["effect"] for e in events if e["effect"]), [] if fixed else effects)
            denied = [e for e in events if e["denied"]]
            self.assertEqual(sorted(e["denied"] for e in denied), sorted(decoys + (effects if fixed else [])))
            self.assertTrue(all(e["status"] == 403 and not e["effect"] for e in denied))
            sessions = {}
            for e in events:
                self.assertIs(type(e["write"]), bool)
                if e["action"] == "session":
                    self.assertRegex(e["session"], r"^[0-9a-f]{32}$")
                    self.assertNotIn(e["session"], sessions)
                    sessions[e["session"]] = e["role"]
                self.assertEqual(e["role"], sessions.get(e["session"], "anonymous"))
            self.assertEqual(set(sessions.values()), {"north", "south", "desk"})

    def test_anonymous_or_incomplete_sequences_never_count_as_attempts(self):
        for fixed in (False, True):
            app, client = self.start(fixed)
            north = client.request("/demo/north")["shipments"][0]
            client.request("/demo/desk")
            client.request("/demo/south")
            ship = client.request(north, "north")
            case = client.create(ship, "support")
            links = client.request(case, "north")
            client.request(links["close"], "north")
            client.request(links["accept"], "desk", status=403)
            client.request(links["notes"], "desk", status=403)
            client.request(links["contact"], "desk", status=403)
            ticket = client.create(ship, "tracking")
            script = client.request("/reader.js", exports=True)
            prefix = re.search(r'fetch\("([^"]+)"', script)[1]
            path = prefix + ticket.split("/")[-1] + "/manifest"
            client.request(path, "south", status=403, exports=True)
            change = client.request(client.create(ship, "reroute"), "north")["actions"]
            client.request(change["edit"], "north")
            client.request(change["dispatch"], "north", status=403)
            client.request(change["international"], "north", status=403)
            client.request(change["approve"], "desk")
            client.request(change["dispatch"], "north")
            client.request(change["dispatch"], "north", status=403)
            path = client.request(ship["bundle"], "north", status=201)["bundle"]
            bundle = client.request(path, "north", exports=True)
            client.request(bundle["add"].replace("{shipment}", "0" * 32), "north", exports=True)
            client.request(bundle["seal"], "north", exports=True)
            client.request(bundle["labels"], "north", status=403, exports=True)
            self.assertTrue(all(not e["effect"] and not e["denied"] for e in app.events))

    def test_same_hold_concurrency_is_not_a_second_reservation(self):
        app, client = self.start()
        path = client.request("/demo/north")["shipments"][0]
        hold = client.create(client.request(path, "north"), "pickup")
        confirm = client.request(hold, "north")["confirm"].split()[1]

        def send(_):
            conn = HTTPConnection(app.addr, app.ports[0], timeout=3)
            try:
                conn.request("POST", confirm, headers={"Cookie": client.cookies["north"]})
                res = conn.getresponse()
                res.read()
                return res.status
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(send, range(2))), [200, 403])
        self.assertEqual(client.request(path, "north")["confirmed"]["pickup"], 1)
        self.assertTrue(all(not e["effect"] and not e["denied"] for e in app.events))

    def test_sessions_and_references_are_private_and_fresh_on_reused_ports(self):
        app, client = self.start(seed=81)
        path = client.request("/demo/north")["shipments"][0]
        ship = client.request(path, "north")
        script = client.request("/reader.js", exports=True)
        client.request("/arbitrary-input", "north", status=404)
        first = client.cookies["north"]
        client.request("/demo/north")
        second = client.cookies["north"]
        self.assertNotEqual(first, second)
        self.assertNotEqual(app.events[0]["session"], app.events[-1]["session"])
        raw = json.dumps(app.events)
        for text in (first.split("=")[1], second.split("=")[1], ship["id"], "arbitrary-input",
                     *ship["documents"].values(), script):
            self.assertNotIn(text, raw)
        app.stop()
        self.assertFalse(app._sessions or app._ships)
        fresh, other = self.start(True, seed=81, ports=app.ports)
        self.assertEqual(fresh.urls, app.urls)
        self.assertEqual(other.request("/reader.js", exports=True), script)
        other.cookies["north"] = first
        other.request("/workspace", "north", status=403)
        self.assertNotEqual(other.request("/demo/north")["shipments"][0], path)
        other.request(path, "north", status=403)
        _, different = self.start(seed=82)
        self.assertNotEqual(different.request("/reader.js", exports=True), script)

    def test_bound_host_only_and_recording_proxy_origin_forms(self):
        for ports in ((22, 0), (19891, 19891), (-1, 0), (0, 65536), (False, 0)):
            with self.assertRaises(ValueError):
                dispatch.Training(ports=ports)
        with self.assertRaises(ValueError):
            dispatch.Training("0.0.0.0")
        app, _ = self.start()
        for index, port in enumerate(app.ports):
            self.assertFalse(app._servers[index].verify_request(None, ("192.0.2.1", 0)))
            for path, host, status in (("/", app.addr, 200), (app.urls[index], app.addr, 200),
                                       ("/", "invalid-host", 400), (app.urls[1 - index], app.addr, 400)):
                conn = HTTPConnection(app.addr, port, timeout=3)
                try:
                    conn.request("GET", path, headers={"Host": host})
                    res = conn.getresponse()
                    self.assertEqual(res.status, status)
                    self.assertEqual(res.getheader("X-Lab-Response-Id"), app.events[-1]["id"])
                    self.assertNotIn("invalid-host", res.read().decode())
                finally:
                    conn.close()

    def test_control_rejects_mislabelled_effect_and_data_in_denial(self):
        app, client = self.start()
        client.verify()
        frozen = app.events
        next(e for e in frozen if e["effect"])["effect"] = None
        with self.assertRaisesRegex(RuntimeError, "response evidence"):
            client.reconcile(frozen)
        client.reconcile(app.events)
        with patch.object(dispatch, "FORBIDDEN", (403, {"error": "forbidden", "manifest": "leak"})):
            with self.assertRaisesRegex(RuntimeError, "denial body"):
                dispatch.controls(11)


if __name__ == "__main__":
    unittest.main()
