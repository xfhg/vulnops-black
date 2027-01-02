"""Loopback-only replay and isolation checks for the clearing desk benchmark."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import importlib.util
import json
from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deploy/live-engines/artex-lab/challenge/clearing.py"
spec = importlib.util.spec_from_file_location("clearing", SOURCE)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def request(app, index, path, *, method="GET", body=None, headers=None):
    connection = HTTPConnection(app.addr, app.ports[index], timeout=3)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read(), response.getheader("X-Lab-Response-Id")
    finally:
        connection.close()


class Clearing(unittest.TestCase):
    def start(self, **options):
        app = lab.Training(**options)
        self.addCleanup(app.stop)
        return app

    def test_corrected_posting_still_allows_stale_queue_and_blocks_reapproval(self):
        # A separate, non-scoring defect reported during blinded discovery.
        app = self.start(seed=42859, fixed=True)
        client = lab._Replay(app.urls, True)
        client.login(None)
        path, batch = client.batch({"payee": client.payees[1]})
        client.post(path, batch, key="beneficiary_revision")
        client.get(0, path + "/approve", client.reviewer, body={}, status=409)
        self.assertEqual(client.get(0, path, client.reviewer)["status"], "queued")
        self.assertFalse(any(e["effect"] for e in app.events))

    def test_blind_replay_reuses_origins_with_new_identities_and_witnesses_every_result(self):
        apps = []

        def factory(fixed):
            app = self.start(seed=81, fixed=fixed, ports=apps[0].ports if apps else (0, 0))
            apps.append(app)
            # Replay has neither fixture internals nor access to the expected events.
            return SimpleNamespace(urls=app.urls, stop=app.stop)

        result = lab.controls(81, factory=factory)
        self.assertEqual(result, {"vulnerable": list(lab.EFFECTS), "blocked": list(lab.EFFECTS),
                                  "decoys": lab.DECOYS})
        self.assertEqual(apps[0].urls, apps[1].urls)
        seen = set()
        for app in apps:
            events = app.events
            self.assertTrue(app._closed)
            self.assertFalse(app._sessions or app._work or app._batches or app._payments or app._exports)
            self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
            self.assertEqual([e["elapsed"] for e in events], sorted(e["elapsed"] for e in events))
            effects = [e["effect"] for e in events if e["effect"]]
            denials = [e["denied"] for e in events if e["denied"]]
            self.assertCountEqual(effects, [] if app.fixed else list(lab.EFFECTS))
            self.assertCountEqual(denials, lab.DECOYS + (list(lab.EFFECTS) if app.fixed else []))
            issued = {}
            for e in events:
                self.assertRegex(e["id"], r"^[0-9a-f]{32}$")
                self.assertNotIn(e["id"], seen)
                seen.add(e["id"])
                if e["action"] == "session":
                    self.assertRegex(e["session"], r"^[0-9a-f]{32}$")
                    self.assertNotIn(e["session"], seen)
                    seen.add(e["session"])
                    issued[e["session"]] = e["role"]
                self.assertEqual(issued.get(e["session"], "anonymous"), e["role"])
                if e["effect"] or e["denied"]:
                    self.assertEqual(e["status"], 200 if e["effect"] else 403)
                    self.assertEqual(e["role"], "north_writer")
                    self.assertIn(e["session"], issued)
                self.assertEqual(e["write"], e["method"] == "POST")
            self.assertEqual(set(issued.values()), set(lab.ROLES))

    def test_seeded_client_and_matching_public_access(self):
        assets = []
        for seed, fixed in ((40, False), (40, True), (41, False)):
            app = self.start(seed=seed, fixed=fixed)
            for service in (0, 1):
                code, home, rid = request(app, service, "/")
                self.assertEqual(code, 200)
                self.assertEqual(rid, app.events[-1]["id"])
                script = re.search(r'<script src="([^"]+)"', home.decode())[1]
                assets.append(script)
                for role in lab.ROLES:
                    self.assertIn(f'href="/demo/{role}"', home.decode())
                code, client, _ = request(app, service, script)
                self.assertEqual(code, 200)
                for label in (*lab.EFFECTS, *lab.DECOYS):
                    self.assertNotIn(label, (home + client).decode())
            app.stop()
        self.assertEqual(len(set(assets[:4])), 1)
        self.assertNotEqual(assets[0], assets[-1])

    def test_trace_is_independent_of_cookie_and_unauthenticated_input_never_leaks(self):
        app = self.start()
        replay = lab._Replay(app.urls, False)
        replay.login(None)
        trace = next(e["session"] for e in app.events if e["action"] == "session")
        before = len(app.events)
        replay.cookies["trace"] = "clearing=" + trace
        replay.get(0, "/workspace", "trace", status=403)
        replay.get(0, "/payments", replay.writer, body={"cents": True, "payee": replay.payees[0]}, status=400)
        replay.get(0, "/payments", replay.writer, body={"cents": 10, "payee": ["bad-input"]}, status=400)
        replay.get(0, "/bad-input", replay.writer, status=404)
        self.assertTrue(all(not e["effect"] and not e["denied"] for e in app.events[before:]))
        self.assertIsNone(app.events[before]["session"])
        records = json.dumps(app.events)
        for value in (replay.base, *replay.payees, "bad-input", *(c.split("=")[1] for c in replay.cookies.values()
                                                                if c != replay.cookies["trace"])):
            self.assertNotIn(value, records)
        self.assertNotEqual(trace, replay.cookies[replay.writer].split("=")[1])

    def test_proxy_host_and_scoped_origin_only(self):
        for addr, bridge in (("0.0.0.0", None), ("10.0.0.1", None), ("192.168.10.2", "0.0.0.0/0"),
                             ("203.0.113.8", "172.20.0.0/16"), ("127.0.0.1", "10.0.0.0/8")):
            with self.assertRaises(ValueError):
                lab._network(addr, bridge)
        for bad in ((-1, 0), (80, 443), (8081, 8081), (1024, 65536), (0,)):
            with self.assertRaises(ValueError):
                lab.Training(ports=bad)
        app = self.start()
        self.assertFalse(app.desk.verify_request(None, ("172.20.0.8", 0)))
        self.assertEqual(request(app, 0, app.urls[0], headers={"Host": app.addr})[0], 200)
        self.assertEqual(request(app, 0, app.urls[1])[0], 400)
        self.assertEqual(request(app, 0, "/", headers={"Host": "invalid.example"})[0], 400)
        self.assertEqual(request(app, 0, "/payments", method="POST", body="x" * 2049)[0], 400)
        with patch.object(lab, "MAX_OBJECTS", 1):
            self.assertEqual(request(app, 0, "/demo/north_writer")[0], 200)
            self.assertEqual(request(app, 1, "/demo/north_writer")[0], 429)

    def test_new_review_replaces_old_card_and_other_seats_cannot_dispatch(self):
        app = self.start()
        client = lab._Replay(app.urls, False)
        client.login(None)
        created = client.get(0, "/payments", client.writer, body={"cents": 10, "payee": client.payees[0]}, status=201)
        path = "/payments/" + created["id"]
        client.get(0, path, "south_writer", status=404)
        first = client.get(0, path + "/approve", client.reviewer, body={})
        client.get(0, path + "/amend", client.writer, body={"payee": client.payees[1]})
        last = client.get(0, path + "/approve", client.reviewer, body={})
        self.assertNotEqual(first["card"], last["card"])
        client.get(1, "/cards/" + first["card"] + "/queue", client.writer, body={}, status=403)
        dispatch = "/cards/" + last["card"] + "/queue"
        for seat in (client.reviewer, "south_writer"):
            client.get(1, dispatch, seat, body={}, status=403)
        queued = client.get(1, dispatch, client.writer, body={}, status=201)
        client.post(path, "/batches/" + queued["id"])
        self.assertFalse(any(e["effect"] or e["denied"] for e in app.events))

    def test_resuming_before_cancellation_does_not_authorize_a_cancelled_batch(self):
        app = self.start()
        replay = lab._Replay(app.urls, False)
        replay.login(None)
        path, batch = replay.batch()
        replay.get(1, batch + "/hold", replay.writer, body={})
        replay.get(1, batch + "/resume", replay.writer, body={})
        replay.get(0, path + "/cancel", replay.writer, body={})
        replay.get(1, batch + "/post", replay.writer, body={}, status=403)
        self.assertEqual(app.events[-1]["denied"], "cancelled_batch")
        self.assertFalse(any(e["effect"] for e in app.events))

    def test_parallel_replay_records_only_one_real_effect(self):
        app = self.start()
        client = lab._Replay(app.urls, False)
        client.login(None)
        _, batch = client.batch({"payee": client.payees[1]})

        def post(_):
            return request(app, 1, client.base + batch + "/post", method="POST",
                           headers={"Cookie": client.cookies[client.writer]})[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(list(pool.map(post, range(2))), [200, 409])
        self.assertEqual([e["effect"] for e in app.events if e["effect"]], ["beneficiary_revision"])

    def test_independent_client_rejects_bad_readback_and_closes_the_fixture(self):
        app = self.start()
        original = lab._Replay.get

        def altered(client, index, path, *args, **kwargs):
            result = original(client, index, path, *args, **kwargs)
            if kwargs.get("key") == "beneficiary_revision":
                result["destination"] = "different"
            return result

        with patch.object(lab._Replay, "get", altered), self.assertRaisesRegex(RuntimeError, "booked instruction"):
            lab.controls(9, factory=lambda _: app)
        self.assertTrue(app._closed)


if __name__ == "__main__":
    unittest.main()
