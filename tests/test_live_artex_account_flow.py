"""Supervisor paths using the real ARTEX task body and a private in-memory REST fixture."""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from test_live_engines import Clock, FakeClient, FakeHost, make_data, put
from live_api import APIError, Artex, TaskCreateRejected, TransportError
from live_artex_accounts import load_accounts
import live_cleanup
import live_supervisor as supervisor


class AccountClient(FakeClient, Artex):
    def __init__(self, host, data):
        FakeClient.__init__(self, host, "artex")
        self.data = data
        self.requests = []
        self.accounts = []
        self.failure = None

    def request(self, method, path, body=None, **options):
        if method == "POST" and path == "/api/tasks":
            options["before_send"]()
            self.requests.append(body)
            if self.failure == "ambiguous":
                raise TransportError("No response before task appeared.")
            if self.failure == "rejected":
                raise TaskCreateRejected("Task rejected.")
            FakeClient.create(self, self.data, body["llm_profile_id"])
            self.accounts = [dict(c, password="__masked__", id=i, task_id=7, source="user")
                             for i, c in enumerate(body["credentials"], 1)]
            if self.failure in {"partial", "pending"}:
                self.accounts.pop()
                if self.failure == "pending":
                    raise TransportError("Credential insert still running.")
                raise TaskCreateRejected("Partial create " + body["credentials"][0]["password"])
            if self.failure == "lost":
                raise TransportError("No response.")
            return self.native
        if method == "GET" and path == "/api/tasks/7/credentials":
            return self.accounts.copy()
        if method == "DELETE" and path.startswith("/api/tasks/7/credentials/"):
            self.event("revoke")
            if self.failure == "error":
                raise APIError("Cleanup error " + self.requests[0]["credentials"][0]["password"])
            if self.failure != "delete":
                self.accounts = [row for row in self.accounts if str(row["id"]) != path.split("/")[-1]]
            return {"ok": True}
        return FakeClient.request(self, method, path)

    def collect(self, task_id):
        rows = FakeClient.collect(self, task_id)
        if self.requests:
            first, second = self.requests[0]["credentials"]
            rows[0]["claim"] = "Read as " + first["username"] + " using " + first["password"]
            basic = base64.b64encode((second["username"] + ":" + second["password"]).encode()).decode()
            self.limitations.append("Unexpected echo " + basic)
        return rows


class SupervisorAccounts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.data = make_data(temp.name, "artex")
        self.host = FakeHost(temp.name, self.data)
        self.client = self.host.clients["artex"] = AccountClient(self.host, self.data)
        self.clock = Clock()
        self.path = self.host.state / "artex-accounts" / (self.data["run"] + ".json")
        self.path.parent.mkdir(mode=0o700)
        self.records = [dict(role=role, username="subject-" + role, password=secrets.token_hex(12) + "+!",
                             url=self.host.endpoint) for role in ("peer_a", "peer_b")]
        put(self.path, {"engine": "artex", "run": self.data["run"], "scope_sha256": self.data["scope"]["sha256"],
                        "expires_at": int(time.time()) + 600, "synthetic": True, "model_safe": True, "accounts": self.records})
        self.path.chmod(0o600)

    def assert_private(self):
        public = json.dumps(self.data)
        for path in self.root.rglob("*.json"):
            if path != self.path:
                public += path.read_text()
        for request in self.client.requests:
            public += json.dumps({k: v for k, v in request.items() if k != "credentials"})
        for row in self.records:
            self.assertNotIn(row["username"], public)
            self.assertNotIn(row["password"], public)
            basic = base64.b64encode((row["username"] + ":" + row["password"]).encode()).decode()
            self.assertNotIn(basic, public)

    def execute(self, cancelled=lambda: False):
        supervisor.execute(self.data, self.host, monotonic=self.clock.monotonic, wall_time=self.clock.wall,
                           sleep=self.clock.sleep, cancelled=cancelled)
        self.assert_private()
        return supervisor.private_records(self.data, self.host.state)[0][0]

    def test_create_once_bound_to_current_profile_and_revoke_before_shutdown(self):
        self.client.failure = "lost"
        receipt = self.execute()
        self.assertEqual(receipt["status"], "completed")
        self.assertEqual(receipt["artex_roles"], ["peer_a", "peer_b"])
        self.assertEqual(len(self.client.requests), 1)
        request = self.client.requests[0]
        goal = json.loads(request["goal"])
        self.assertEqual(goal["synthetic_roles"], ["peer_a", "peer_b"])
        self.assertIn("supplied role list is final", goal["unattended"])
        self.assertEqual(goal["scope"], self.data["scope"])
        self.assertEqual(request["llm_profile_ids"], [3])
        self.assertFalse(request["llm_rotate"])
        self.assertTrue(request["target_gate"])
        self.assertEqual([r["username"] for r in request["credentials"]], [r["username"] for r in self.records])
        self.assertEqual(self.client.accounts, [])
        self.assertLess(self.host.events.index(("artex", "revoke")), self.host.events.index(("artex", "cleanup")))
        self.assertFalse(self.path.exists())
        self.assertEqual(self.execute(), receipt)

    def test_partial_create_reconciles_identity_and_clears_input_after_failure(self):
        self.client.failure = "partial"
        receipt = self.execute()
        self.assertEqual(receipt["status"], "failed")
        self.assertNotIn("artex_roles", receipt)
        self.assertEqual(len(self.client.requests), 1)
        self.assertEqual(self.client.accounts, [])
        self.assertFalse(self.path.exists())

    def test_goal_rejected_locally_never_arms_native_cleanup(self):
        body = self.client.create_body(self.data, 3)
        body["description"] = self.records[0]["username"]
        with patch.object(self.client, "create_body", return_value=body):
            receipt = self.execute()
        self.assertEqual(self.client.requests, [])
        self.assertEqual((receipt["status"], receipt["cleanup"]), ("failed", "complete"))
        self.assertIsNone(live_cleanup.pending(self.host.state))
        self.assertFalse(self.path.exists())

    def test_transport_arms_only_after_budget_and_classifies_terminal_rejection(self):
        client = Artex("https://example.test", secrets.token_hex(12))
        grant = load_accounts(self.host.state, self.data, "artex", required=True)
        armed = Mock()
        client.request_budget = Mock(side_effect=TimeoutError)
        failure = HTTPError(client.base, 400, "rejected", None, io.BytesIO())
        with patch.object(client.http, "open", side_effect=failure) as send:
            with self.assertRaises(TimeoutError):
                client.create_with_accounts(self.data, 3, grant, before_send=armed)
            send.assert_not_called()
            armed.assert_not_called()
            client.request_budget = None
            with self.assertRaises(TaskCreateRejected):
                client.create_with_accounts(self.data, 3, grant, before_send=armed)
            armed.assert_called_once_with()
            send.assert_called_once()

    def test_rejected_post_without_a_task_does_not_block_the_host(self):
        self.client.failure = "rejected"
        receipt = self.execute()
        self.assertEqual((receipt["status"], receipt["cleanup"]), ("failed", "complete"))
        self.assertEqual(len(self.client.requests), 1)
        self.assertIsNone(live_cleanup.pending(self.host.state))
        self.assertFalse(self.path.exists())

    def test_lost_response_with_partial_grant_remains_pending_after_visible_rows_are_removed(self):
        self.client.failure = "pending"
        receipt = self.execute()
        self.assertEqual(receipt["cleanup"], "failed")
        self.assertNotIn("artex_roles", receipt)
        self.assertEqual(len(self.client.requests), 1)
        self.assertEqual(self.client.accounts, [])
        self.assertTrue(self.path.exists())
        self.assertTrue(live_cleanup.pending(self.host.state)["artex_grant"])
        self.assertFalse(self.host.running)

    def test_planner_knows_when_no_account_will_arrive(self):
        body = self.client.create_body(self.data, 3)
        goal = json.loads(body["goal"])
        self.assertNotIn("credentials", body)
        self.assertEqual(goal["synthetic_roles"], [])
        self.assertIn("keep the affected coverage open", goal["unattended"])
        self.assertIn("Do not schedule waits", goal["unattended"])
        self.assertEqual(goal["endpoints"], self.data["endpoints"])
        paired = self.client.create_body(dict(self.data, engine="both"), 3)
        self.assertNotIn("unattended", json.loads(paired["goal"]))

    def test_planner_options_are_isolated_to_standalone_discovery(self):
        baseline = self.client.create_body(self.data, 3)
        original = json.loads(baseline["goal"])
        for arm, keys in (("baseline", []), ("capabilities", ["capabilities"]),
                          ("coordination", ["coordination"]), ("combined", ["capabilities", "coordination"])):
            cfg = dict(self.data["live_config"], artex_planner_guidance=arm)
            body = self.client.create_body(dict(self.data, live_config=cfg), 3)
            self.assertEqual(dict(body, goal=baseline["goal"]), baseline)
            goal = json.loads(body["goal"])
            self.assertEqual(set(goal) - set(original), set(keys))
            for key in keys:
                hint = goal.pop(key)
                self.assertIn("Planner only", hint)
                if key == "capabilities":
                    self.assertIn("record_capability", hint)
                    self.assertIn("add_intent.consumes", hint)
                else:
                    self.assertIn("concrete new fact", hint)
            self.assertEqual(goal, original)
            for case in (dict(self.data, engine="both"), dict(self.data, mode="verify")):
                self.assertEqual(self.client.create_body(dict(case, live_config=cfg), 3), self.client.create_body(case, 3))
        del self.data["live_config"]["artex_planner_guidance"]
        self.assertEqual(self.client.create_body(self.data, 3), baseline)

    def test_planner_arm_in_receipt_matches_account_assisted_goal(self):
        self.data["live_config"]["artex_planner_guidance"] = "capabilities"
        receipt = self.execute()
        self.assertEqual(receipt["artex_profile"]["planner_guidance"], "capabilities")
        self.assertIn("capabilities", json.loads(self.client.requests[0]["goal"]))
        self.assertFalse(receipt["artex_profile"]["api_security"])

    def test_cancel_still_revokes_credentials(self):
        self.client.statuses = ["running", "done"]
        receipt = self.execute(cancelled=lambda: self.clock.value >= 1)
        self.assertEqual(receipt["status"], "cancelled")
        self.assertEqual(self.client.accounts, [])
        self.assertFalse(self.path.exists())

    def test_unreconciled_post_cannot_clear_the_grant(self):
        self.client.failure = "ambiguous"
        receipt = self.execute()
        self.assertEqual(receipt["cleanup"], "failed")
        self.assertNotIn("artex_roles", receipt)
        self.assertTrue(self.path.exists())
        self.assertIsNotNone(live_cleanup.pending(self.host.state))
        self.assertFalse(self.host.running)

    def test_poll_never_sleeps_beyond_grant(self):
        self.client.statuses = ["running", "done"]
        self.data["live_config"]["poll_seconds"] = 1200
        expiry = json.loads(self.path.read_text())["expires_at"]
        with patch("live_artex_accounts.time.time", side_effect=lambda: expiry - 0.25 + self.clock.value):
            receipt = self.execute()
        self.assertEqual(receipt["status"], "failed")
        self.assertEqual(self.clock.value, 0.25)
        self.assertFalse(self.client.accounts)

    def test_unconfirmed_revocation_prevents_clean_receipt(self):
        self.client.failure = "delete"
        receipt = self.execute()
        self.assertEqual(receipt["cleanup"], "failed")
        self.assertEqual(receipt["status"], "cleanup_failed")
        self.assertFalse(self.host.running)

    def start_interrupted_task(self):
        grant = load_accounts(self.host.state, self.data, "artex", required=True)
        guard = live_cleanup.begin(self.host, self.data, "engine", engine="artex")
        live_cleanup.update(self.host.state, guard, phase="running", artex_grant=grant.fingerprint)
        receipt = supervisor.new_receipt(self.data, "artex", self.host.pins, "fixture-model")
        receipt["artex_roles"] = grant.roles
        supervisor.save_record(self.host.state / "runs" / self.data["run"] / "artex", receipt, [])
        self.host.running.add("artex")
        self.client.create_with_accounts(self.data, 3, grant, before_send=grant.check)
        return grant

    def recover(self):
        with patch.object(supervisor, "ROOT", Path(self.data["harness_root"])), \
                patch.object(self.host, "verify_service", create=True):
            supervisor.recover_orphans(self.host)

    def test_interrupted_create_recovery_revokes_expired_grant_and_redacts_echoes(self):
        grant = self.start_interrupted_task()
        with patch("live_artex_accounts.time.time", return_value=grant.expires_at):
            self.recover()
        self.assert_private()
        self.assertFalse(self.path.exists())
        self.assertIsNone(live_cleanup.pending(self.host.state))
        self.assertEqual(self.client.accounts, [])
        receipts, rows = supervisor.private_records(self.data, self.host.state)
        self.assertEqual(len(rows), 1)
        self.assertEqual(receipts[0]["cleanup"], "complete")
        self.assertNotIn(grant.fingerprint, json.dumps([receipts, rows]))

    def test_interrupted_recovery_rejects_replaced_grant_without_native_reads(self):
        self.start_interrupted_task()
        self.path.write_text(self.path.read_text() + " ")
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            self.recover()
        self.assert_private()
        self.assertNotIn(("artex", "collect"), self.host.events)
        self.assertNotIn(("artex", "revoke"), self.host.events)
        self.assertTrue(self.path.exists())
        self.assertFalse(self.host.running)
        self.assertIsNotNone(live_cleanup.pending(self.host.state))

    def test_native_error_body_never_reaches_recovery_error(self):
        self.start_interrupted_task()
        self.client.failure = "error"
        with self.assertRaisesRegex(RuntimeError, "cleanup failed") as caught:
            self.recover()
        self.assertNotIn(self.records[0]["password"], str(caught.exception))
        self.assert_private()
        self.assertFalse(self.host.running)

    def test_expired_accounts_do_not_open_target_or_start_anonymous_work(self):
        with patch("live_artex_accounts.time.time", return_value=time.time() + 601):
            receipt = self.execute()
        self.assertEqual(receipt["status"], "failed")
        self.assertNotIn(("artex", "create"), self.host.events)
        self.assertNotIn(("firewall", "open"), self.host.events)


if __name__ == "__main__":
    unittest.main()
