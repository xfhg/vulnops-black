"""Offline ARTEX 0.7.1 task, intent and operator-handoff contracts."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_artex import attend, deny_outside
from live_contract import compile_scope


class ArtexTask(unittest.TestCase):
    def setUp(self):
        self.data = {"run": "lab", "endpoints": [{"url": "https://app.example/lab"}],
                     "scope": compile_scope({"application": "lab", "targets": [
                         {"host": "app.example", "protocol": "tcp", "ports": [443]}]},
                         resolver=lambda _: ["192.0.2.5"])}
        self.task = {"id": "7", "name": "vulnops-lab-artex", "status": "running", "target_gate": True}
        self.intent = {"id": "12", "type": "intent", "state": "paused"}
        self.pages = [{"items": [self.intent], "has_more": False}]
        self.reporting = False

    def request(self, method, url, body=None):
        self.assertEqual(method, "GET")
        if url == "/api/conversations":
            return {"conversations": [{"agent_key": "reporter", "running": self.reporting}]}
        if url.startswith("/api/exploration/intents?task=7&page=1"):
            return self.pages[1 if "&before=15" in url else 0]
        self.fail("unexpected worker interaction: " + url)

    def test_target_refusal_is_limited_to_outside_destinations_and_wildcard_ports(self):
        target = {"host": "app.example", "port": 443, "outcome": "requested",
                  "reason": "no_pin", "resolved_ips": ["192.0.2.5"]}
        for update in ({"port": 0}, {"port": 8443}, {"host": "other.example"}, {"host": "192.0.2.9"}):
            self.assertTrue(deny_outside(self.data, dict(target, **update)))
        for update in ({}, {"host": "192.0.2.5"}, {"resolved_ips": ["192.0.2.77"]},
                       {"reason": "new_ip", "port": 0}, {"reason": "revoked", "port": 0},
                       {"outcome": "denied", "port": 0}, {"port": 0, "pin_id": 9},
                       {"port": 0, "redirect_from": "other.example"}, {"port": None}, {"port": False}):
            self.assertFalse(deny_outside(self.data, dict(target, **update)))

    def test_paused_workers_never_receive_invented_operator_input(self):
        self.pages.insert(0, {"items": [dict(self.intent, id="15", inherited=True)], "has_more": True})
        self.assertIsNone(attend(self, self.task, self.data))
        for state in ("active", "retrying", "stalled", "waiting"):
            self.task["planning"] = {"state": state, "next_check_at": "2030-01-02T03:04:05Z"}
            self.assertIsNone(attend(self, self.task, self.data))
        self.task["planning"] = {"state": "waiting", "next_check_at": None}
        self.assertIn("operator input", attend(self, self.task, self.data))
        self.task["planning"] = {"state": "needs_attention"}
        self.assertIn("operator input", attend(self, self.task, self.data))

    def test_legacy_and_udp_permissions_are_not_assumed_absent(self):
        self.data["scope"] = compile_scope({"application": "lab", "targets": [
            {"cidr": "192.0.2.0/24", "protocol": "tcp", "ports": [8443]},
            {"host": "192.0.2.7", "protocol": "udp", "ports": [53]}]})
        for host, port in (("app.example", 8443), ("192.0.2.10", 8443), ("192.0.2.7", 53)):
            self.assertFalse(deny_outside(self.data, {"host": host, "port": port, "reason": "no_pin",
                                                      "outcome": "requested"}))

    def test_mixed_pause_leaves_other_work_untouched(self):
        self.pages[0]["items"].append(dict(self.intent, id="17", state="running"))
        self.assertIsNone(attend(self, self.task, self.data))

    def test_native_wait_does_not_override_active_or_scheduled_work(self):
        self.task["planning"] = {"state": "waiting", "reason": "No verified traffic_ref"}
        for state in ("running", "open"):
            self.intent["state"] = state
            self.assertIsNone(attend(self, self.task, self.data))
        self.intent["state"] = "done"
        self.reporting = True
        self.assertIsNone(attend(self, self.task, self.data))
        self.reporting = False
        self.assertIsNone(attend(self, self.task, self.data))
        for state in ("retrying", "stalled", "active", "waiting"):
            self.task["planning"] = {"state": state, "reason": "Scheduled dependency"}
            self.assertIsNone(attend(self, self.task, self.data))
        self.task["planning"] = {"state": "needs_attention"}
        self.reporting = True
        self.assertIsNone(attend(self, self.task, self.data))
        self.reporting = False
        self.assertIn("unresolved", attend(self, self.task, self.data))

    def test_task_ownership_and_gate_before_worker_status(self):
        with self.assertRaises(ValueError):
            attend(self, dict(self.task, name="unrelated"), self.data)
        self.assertIn("target gate", attend(self, dict(self.task, target_gate=False), self.data))
        for update in ({"status": "done"}, {"paused": True}, {"queued": True}):
            self.assertIsNone(attend(self, dict(self.task, **update), self.data))


if __name__ == "__main__":
    unittest.main()
