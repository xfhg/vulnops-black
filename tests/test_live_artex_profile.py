"""Worker-only ARTEX profile and crash recovery against the 0.7.1 REST contract."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_artex_profile as profile

ORIGINAL = ("Preserve {{.DataDir}} and the existing constraints.\n"
            "Operator handoff on environmental blocks:\n- Stop on first failure."
            "\n- Call ask_operator and wait.")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Native:
    """Keep the per-agent and per-skill views independent for read-back tests."""

    def __init__(self):
        self.worker = "42"
        self.skills = {"api-recon"}
        self.agents = {"7"}
        self.handoff = ["pentest"]
        self.history = [ORIGINAL]
        self.writes = []
        self.failed = None
        self.stale = False

    def request(self, method, route, body=None):
        if method == "GET":
            if route == "/api/agents/worker":
                return {"agent": {"id": self.worker, "key": "worker", "enabled": True},
                        "prompt": self.history[-1], "visibility": {"skill": sorted(self.skills)},
                        "versions": [{"version": i, "template_text": text}
                                     for i, text in reversed(list(enumerate(self.history, 1)))]}
            if route == "/api/visibility/skill/api-security":
                return {"agents": sorted(self.agents)}
            if route == "/api/tools":
                return {"tools": [{"key": "ask_operator", "system": True, "enabled": True, "agents": self.handoff}]}
            for name in ("api-recon", "api-security"):
                if route == f"/api/skills/{name}/files/SKILL.md":
                    return {"content": name}
        elif method == "PUT" and route == "/api/agents/worker/prompt":
            self.writes.append(body)
            self.history.append(body["template"])
            if self.failed == method:
                self.failed = None
                raise TimeoutError("lost prompt response")
            return {"version": len(self.history)}
        elif method == "POST" and route == "/api/visibility/skill/toggle":
            self.writes.append(body)
            if body != {"agent_id": "42", "skill_name": "api-security", "visible": body["visible"]}:
                raise AssertionError("unexpected visibility change")
            if body["visible"]:
                self.agents.add(self.worker)
                if not self.stale:
                    self.skills.add("api-security")
            else:
                self.agents.discard(self.worker)
                self.skills.discard("api-security")
            if self.failed == method:
                self.failed = None
                raise KeyboardInterrupt
            return {"ok": True}
        raise AssertionError((method, route))


class WorkerProfile(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.api = Native()
        self.enterContext(patch.object(profile, "PROMPT_SHA256", sha(ORIGINAL)))
        self.enterContext(patch.object(profile, "SKILL_SHA256", {key: sha(key) for key in profile.SKILL_SHA256}))

    def assert_restored(self):
        self.assertEqual(self.api.history[-1], ORIGINAL)
        self.assertEqual(self.api.agents, {"7"})
        self.assertEqual(self.api.skills, {"api-recon"})
        self.assertFalse(profile.pending(self.state))

    def test_worker_only_verified_then_restored(self):
        result = profile.apply(self.api, self.state)
        prompt = self.api.history[-1]
        self.assertNotIn("ask_operator", prompt)
        for text in ("{{.DataDir}}", "Stop on first failure", "record_fact", "missing prerequisite",
                     "independent work", "Skill tool", "vulnops-unattended-v1", "outcome=blocked",
                     "revisit_condition", "api-security is visible", "load it with Skill",
                     "No credential guessing or cryptographic testing"):
            self.assertIn(text, prompt)
        for category in ("account", "role", "approval", "other"):
            self.assertIn(f"[blocked-prerequisite:{category}]", prompt)
        self.assertEqual(self.api.agents, {"7", "42"})
        self.assertEqual(result, {"api_security": True, "profile": "vulnops-unattended-v1",
                                  "worker_prompt_version": 2, "worker_prompt_sha256": sha(prompt),
                                  "visible_skills": ["api-recon", "api-security"]})
        self.assertEqual(json.loads((self.state / profile.JOURNAL).read_text()),
                         {"worker": "42", "agents": ["7"], "profile": "vulnops-unattended-v1"})
        profile.restore(self.api, self.state)
        profile.restore(self.api, self.state)
        self.assert_restored()
        self.assertEqual(len(self.api.history), 3)

    def test_new_run_recovers_previous_trial_and_uses_same_prompt(self):
        with_skill = profile.apply(self.api, self.state)
        without = profile.apply(self.api, self.state, api_security=False)
        self.assertEqual(self.api.history[-2], ORIGINAL)
        self.assertEqual(with_skill["worker_prompt_sha256"], without["worker_prompt_sha256"])
        self.assertEqual(without["visible_skills"], ["api-recon"])
        self.assertFalse(without["api_security"])
        profile.restore(self.api, self.state)
        self.assert_restored()

    def test_recon_arm_restores_preexisting_security_visibility(self):
        self.api.agents.add("42")
        self.api.skills.add("api-security")
        profile.apply(self.api, self.state, api_security=False)
        self.assertEqual(self.api.agents, {"7"})
        profile.restore(self.api, self.state)
        self.assertEqual(self.api.agents, {"7", "42"})
        self.assertEqual(self.api.skills, {"api-recon", "api-security"})

    def test_lost_response_and_interruption_roll_back_both_settings(self):
        for method, error in (("PUT", TimeoutError), ("POST", KeyboardInterrupt)):
            self.api.failed = method
            with self.assertRaises(error):
                profile.apply(self.api, self.state)
            self.assert_restored()

    def test_stale_worker_visibility_fails_and_undoes_assignment(self):
        self.api.stale = True
        with self.assertRaisesRegex(ValueError, "visibility"):
            profile.apply(self.api, self.state)
        self.assert_restored()

    def test_rejects_unqualified_inputs_before_writing(self):
        for changed in ("interactive", "custom", "recon", "security", "visibility"):
            with self.subTest(changed=changed):
                api = Native()
                if changed == "interactive":
                    api.handoff.append("worker")
                elif changed == "custom":
                    api.history.append("Custom template")
                elif changed == "recon":
                    api.skills.clear()
                elif changed == "visibility":
                    api.agents.add("42")
                elif changed == "security":
                    profile.SKILL_SHA256["api-security"] = sha("different")
                with self.assertRaises(ValueError):
                    profile.apply(api, self.state)
                self.assertEqual(api.writes, [])
                self.assertFalse(profile.pending(self.state))

    def test_restore_failure_keeps_journal_for_recovery(self):
        profile.apply(self.api, self.state)
        self.api.failed = "POST"
        with self.assertRaises(KeyboardInterrupt):
            profile.restore(self.api, self.state)
        self.assertEqual(self.api.history[-1], ORIGINAL)
        self.assertTrue(profile.pending(self.state))
        profile.restore(self.api, self.state)
        self.assert_restored()

    def test_foreign_task_requires_a_new_verified_session_to_restore_profile(self):
        from live_api import TaskMismatch
        from live_supervisor import restore_artex

        profile.apply(self.api, self.state)
        host, rejected, grant = Mock(state=self.state), Mock(), Mock(fingerprint="private")
        host.client.return_value = Mock(wraps=self.api)
        host.client.return_value.login = Mock()
        rejected.tasks.side_effect = TaskMismatch("task replaced")
        with self.assertRaises(TaskMismatch):
            restore_artex(host, {"artex_grant": "private"}, rejected, grant, {"run": "test", "task_id": "1"})
        rejected.request.assert_not_called()
        grant.revoke.assert_not_called()
        host.verify_service.assert_called_once_with("artex")
        host.client.return_value.login.assert_called_once_with()
        self.assert_restored()

    def test_supervisor_restores_on_success_cancel_and_launch_failure(self):
        from test_live_engines import Clock, FakeClient, FakeHost, make_data, put
        from live_api import Artex
        import live_supervisor as supervisor

        class Adapter(FakeClient, Artex):
            prepare_profile = Artex.prepare_profile

            def request(client, method, route, body=None, **options):
                if route.startswith(("/api/tasks/", "/api/exploration/")) or "/usage?" in route:
                    return FakeClient.request(client, method, route)
                if method == "PUT":
                    client.event("restore" if body["template"] == ORIGINAL else "profile")
                return self.api.request(method, route, body)

        for expected in ("completed", "cancelled", "failed"):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as root:
                data = make_data(root, "artex")
                data["live_config"]["artex_api_security"] = True
                put(Path(data["input"]), data)
                host, clock = FakeHost(root, data), Clock()
                client = host.clients["artex"] = Adapter(host, "artex")
                if expected == "failed":
                    client.create_error = "launch failed"
                if expected == "cancelled":
                    client.statuses = ["running", "done"]
                supervisor.execute(data, host, monotonic=clock.monotonic, wall_time=clock.wall, sleep=clock.sleep,
                                   cancelled=lambda: clock.value >= 1)
                receipt = supervisor.private_records(data, host.state)[0][0]
                self.assertEqual(receipt["status"], expected)
                self.assertEqual(receipt["cleanup"], "complete")
                self.assertTrue(receipt["artex_profile"]["api_security"])
                self.assertLess(host.events.index(("artex", "profile")), host.events.index(("firewall", "open")))
                self.assertLess(host.events.index(("artex", "restore")), host.events.index(("artex", "cleanup")))
                self.assertFalse(profile.pending(host.state))
                self.assert_restored()

    def test_never_overwrites_a_replaced_worker_or_unrelated_edit(self):
        profile.apply(self.api, self.state)
        self.api.worker = "88"
        with self.assertRaisesRegex(ValueError, "identity"):
            profile.restore(self.api, self.state)
        self.assertEqual(len(self.api.writes), 2)
        self.api.worker = "42"
        self.api.history.append("Operator updated")
        with self.assertRaisesRegex(ValueError, "outside the run"):
            profile.restore(self.api, self.state)
        self.assertEqual(self.api.history[-1], "Operator updated")
        self.assertEqual(self.api.agents, {"7"})
        self.assertTrue(profile.pending(self.state))
