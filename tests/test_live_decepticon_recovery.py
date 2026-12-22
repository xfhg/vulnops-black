"""Offline v2.2.2 engagement tests using LangGraph API 0.10 wire shapes."""
import asyncio
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from live_decepticon import Decepticon


class DecepticonRecovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        (self.workspace / "plan").mkdir()
        (self.workspace / "plan/roe.json").write_text(json.dumps({
            "engagement_name": "fixture", "machine_enforcement": {"in_scope": ["example.test"]}}))
        modules = {name: MagicMock() for name in (
            "decepticon.mcp_server.config", "decepticon.mcp_server.engagements", "langgraph_sdk",
            "decepticon.middleware.kg_internal.store", "decepticon.tools.reporting.kg_adapter",
            "decepticon.tools.research.sarif_export")}
        modules["decepticon.middleware.kg_internal.store"].KGStore.from_env.return_value.execute_read.return_value = [{"n": 0}]
        modules["decepticon.tools.research.sarif_export"].export_findings_to_sarif.return_value = {"runs": [{"results": []}]}
        self.enterContext(patch.dict(sys.modules, modules))
        with patch.dict(os.environ, DECEPTICON_RUNTIME_ENGAGEMENT="fixture"):
            self.main = runpy.run_path(str(ROOT / "deploy/live-engines/engagement.py"))["main"]
        self.main.__globals__["Path"] = lambda path: self.workspace / Path(path).relative_to("/workspace")
        self.root, self.thread = str(uuid4()), str(uuid4())
        self.run = {"run_id": self.root, "thread_id": self.thread, "status": "error", "metadata": {}}
        self.state = {"values": {"objectives": [{"status": "completed"}],
                                 "engagement_name": "fixture", "workspace_path": "/workspace"}}
        self.api = api = modules["decepticon.mcp_server.engagements"].EngagementClient.return_value
        api.list_engagements = AsyncMock(return_value=[SimpleNamespace(engagement_name="fixture", thread_id=self.thread)])
        api.get_state = AsyncMock(return_value=self.state)
        api.latest_run = AsyncMock(side_effect=lambda thread: self.run)
        self.runs = modules["langgraph_sdk"].get_client.return_value.runs
        self.error = {"error": "GraphRecursionError", "message": "Recursion limit of 400 reached without hitting a stop condition."}
        self.runs.join = AsyncMock(return_value={"__error__": self.error})
        self.runs.cancel = AsyncMock()
        def create(thread, **kwargs):
            self.assertEqual(thread, self.thread)
            self.assertEqual(kwargs["metadata"]["vulnops_parent"], self.run["run_id"])
            self.assertEqual(kwargs["config"]["configurable"]["engagement_name"], "fixture")
            self.run = {"run_id": str(uuid4()), "thread_id": thread, "status": "pending", "metadata": kwargs["metadata"]}
            return self.run
        self.runs.create = AsyncMock(side_effect=create)
        self.client = self.connect()

    def connect(self):
        client = Decepticon(None)
        def call(op, **args):
            if op == "collect":
                args["artifact_limit"] = 100000
            return asyncio.run(self.main({"op": op, **args}))
        client.call = call
        self.assertEqual(client.tasks()[0]["id"], self.root)
        return client

    def test_continuation_restart_cancel_and_no_progress(self):
        for i in range(3):
            self.run["status"] = "error"
            self.assertEqual(self.client.task(self.root)["status"], "running")
            self.client = self.connect()
            self.state["values"]["objectives"].append({"status": "completed"})
        self.client.pause(self.root)
        self.runs.cancel.assert_awaited_once_with(self.thread, self.run["run_id"], wait=True)
        self.run["status"] = "error"
        self.state["values"]["objectives"].pop()
        self.assertEqual(self.client.task(self.root)["status"], "failed")
        self.assertIn("without further", self.client.limitations[-1])
        self.assertEqual(self.runs.create.await_count, 3)

    def test_resume_only_native_unfinished_search_with_progress(self):
        message = "Repeated premature closure: OPPLAN search remains unfinished; preserve checkpoint for resumption"
        self.error.update(error="SearchContractError", message=message)
        values = self.state["values"]
        self.assertEqual(self.client.task(self.root)["status"], "failed")
        values.update(search_state=json.dumps({"status": "searching", "thread_id": self.thread, "run_id": self.root}), search_receipt="existing")
        self.assertEqual(self.client.task(self.root)["status"], "failed")
        values.pop("search_receipt")
        with patch.dict(self.error, message="Review current OPPLAN before finalization"):
            self.assertEqual(self.client.task(self.root)["status"], "failed")
        self.runs.create.assert_not_awaited()
        self.assertEqual(self.client.task(self.root)["status"], "running")
        self.assertIn("finalize_search", self.runs.create.await_args.kwargs["input"]["messages"][0]["content"])
        self.run["status"] = "error"
        self.assertEqual(self.client.task(self.root)["status"], "failed")
        self.runs.create.assert_awaited_once()

    def test_continue_loaded_plan_without_repeated_bootstrap(self):
        leaf, search = str(uuid4()), str(uuid4())
        session = dict(thread_id=self.thread, run_id=search, status="searching", reviewed_task_ids=["a"])
        values = self.state["values"]
        values.update(plan_revision=8, search_state=json.dumps(session),
                      objectives=[dict(id=leaf, title="untrusted content", status="in-progress")])
        self.assertEqual(self.client.task(self.root)["status"], "running")
        child = self.runs.create.await_args.kwargs
        self.assertEqual(child["config"]["configurable"]["search_run_id"], search)
        self.assertEqual(list(child["input"]), ["messages"])
        self.assertEqual(child["input"]["messages"][0]["additional_kwargs"], {"vulnops_resume": True})
        prompt = child["input"]["messages"][0]["content"]
        self.assertIn("revision 8 is already loaded", prompt)
        self.assertIn("get_objective for " + leaf, prompt)
        self.assertNotIn("untrusted content", prompt)
        self.run["status"] = "error"
        values.update(plan_revision=9, messages=[{"name": "load_opplan"}] * 109)
        self.assertEqual(self.client.task(self.root)["status"], "failed")
        session["reviewed_task_ids"].append("b")
        values.update(search_state=json.dumps(session), objectives=[dict(id=leaf, status="pending")])
        self.assertEqual(self.client.task(self.root)["status"], "running")
        self.assertIn("Start with list_objectives", self.runs.create.await_args.kwargs["input"]["messages"][0]["content"])
        self.run["status"] = "error"
        for changed in ({"thread_id": "other"}, {"run_id": ""}, {"status": "terminal"}):
            values["search_state"] = json.dumps({**session, **changed})
            with self.assertRaisesRegex(ValueError, "unbound or closed"):
                self.client.task(self.root)
        self.assertEqual(self.runs.create.await_count, 2)

    def test_start_and_continuation_explain_native_closure_without_setting_the_verdict(self):
        self.api.list_engagements.return_value = []
        self.api.start = AsyncMock(return_value=SimpleNamespace(thread_id=self.thread, run_id=self.root))
        self.client.call("start", name="fixture", targets=["https://example.test"], instruction="Investigate.")
        initial = self.api.start.await_args.kwargs["instruction"]
        self.assertTrue(initial.startswith("Investigate."))
        self.assertEqual(self.client.task(self.root)["status"], "running")
        resume = self.runs.create.await_args.kwargs["input"]["messages"][0]["content"]
        for instruction in (initial, resume):
            for term in ("search_exhausted", "metadata.status", "refuted", "blocked", "independently_verified"):
                self.assertIn(term, instruction)
        self.assertNotIn("search_receipt", self.state["values"])

    def test_completed_search_requires_native_receipt(self):
        self.run["status"] = "success"
        values = self.state["values"]
        state = dict(status="terminal", thread_id=self.thread, run_id=str(uuid4()), plan_revision=4,
                     disposition="search_exhausted")
        values["search_state"] = json.dumps(state)
        for receipt in ({}, dict(state, run_id=self.root), dict(state, plan_revision=3),
                        dict(state, thread_id=str(uuid4())), dict(state, disposition="blocked")):
            values["search_receipt"] = json.dumps(receipt)
            self.assertEqual(self.client.task(self.root)["status"], "failed")
        values["search_receipt"] = json.dumps(state)
        self.assertEqual(self.client.task(self.root)["status"], "completed")
        state["disposition"] = "blocked"
        values["search_state"] = values["search_receipt"] = json.dumps(state)
        self.assertEqual(self.client.task(self.root)["status"], "completed")
        self.assertIn("blocked", self.client.limitations[-1])
        self.runs.create.assert_not_awaited()

    def test_never_retry_unrelated_errors_interrupts_or_unbound_scope(self):
        for status in ("interrupted", "timeout", "cancelled", "success"):
            self.run["status"] = status
            self.client.task(self.root)
        self.runs.join.assert_not_awaited()
        self.run["status"] = "error"
        for key, value in (("error", "RuntimeError"), ("message", "Recursion limit of 42 reached")):
            with patch.dict(self.error, {key: value}):
                self.assertEqual(self.client.task(self.root)["status"], "failed")
        with patch.dict(self.state["values"], engagement_name="other"), self.assertRaises(ValueError):
            self.client.task(self.root)
        with patch.dict(self.state, tasks=[{"interrupts": ["permission"]}]), self.assertRaises(ValueError):
            self.client.task(self.root)
        self.run["run_id"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "native run changed"):
            self.client.task(self.root)
        self.runs.create.assert_not_awaited()

    def test_events_include_workers_without_double_counting_controller(self):
        self.state["values"]["messages"] = [{"usage_metadata": {"input_tokens": 10}}]
        self.client.collect(self.root)
        self.assertIn("controller messages only", self.client.limitations[-1])
        events = [{"type": "llm.response", "agent": agent, "payload": {"usage": {
            "input_tokens": n, "output_tokens": 3, "input_token_details": {"cache_read": 7}}}}
            for agent, n in (("decepticon", 10), ("recon", 20))]
        path = self.workspace / "events.jsonl"
        path.write_text("\n".join(map(json.dumps, events + [{"type": "llm.call"}])) + "\n{")
        self.client.collect(self.root)
        self.assertEqual(self.client.usage(self.root), {"calls": 2, "input_tokens": 30, "output_tokens": 6,
                                                       "total_tokens": 36, "cache_read_tokens": 14})
        self.assertIn("partial", self.client.limitations[-1])

    def test_latest_committed_draft_preserves_verdict_and_identity(self):
        uid = str(uuid4())
        draft = {"kind": "finding", "title": "Synthetic observation", "severity": "low",
                 "metadata": {"verification_status": "verified", "report_status": "draft"}}
        item = {"label": "FIND-01", "document_uuid": uid, "draft": {"title": "uncommitted"},
                "revisions": [{"schema_version": 2, "document_uuid": uid, "revision": 1, "draft": draft}]}
        registry = {"schema_version": 2, "artifacts": {uid: item}}
        self.state["values"]["artifact_registry"] = json.dumps(registry)
        self.client.task(self.root)
        rows = self.connect().collect(self.root)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["task_id"], self.root)
        self.assertIn("revision 1 (draft, verified)", rows[0]["title"])
        self.assertNotIn("uncommitted", str(rows))
        registry["materialized"] = True
        draft["metadata"]["report_status"] = "complete"
        self.state["values"]["artifact_registry"] = registry
        self.assertIn("revision 1 (complete, verified)", self.client.collect(self.root)[0]["title"])
        (self.workspace / "findings").mkdir()
        (self.workspace / "findings/FIND-01.md").write_text("stale alias")
        draft["metadata"]["verification_status"] = "false_positive"
        self.state["values"]["artifact_registry"] = registry
        self.assertEqual(self.client.collect(self.root), [])
        registry["schema_version"] = 1
        self.assertEqual(self.client.collect(self.root), [])
        self.assertTrue(any("unsupported" in note for note in self.client.limitations))


if __name__ == "__main__":
    unittest.main()
