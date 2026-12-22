"""Executed via Compose exec inside the pinned Decepticon container. JSON on stdin/stdout."""
import asyncio
import json
import os
from importlib.metadata import version
from pathlib import Path
from uuid import UUID
import re
import sys

from decepticon.mcp_server.config import ServerConfig
from decepticon.mcp_server.engagements import EngagementClient
from langgraph_sdk import get_client

NAME = os.environ["DECEPTICON_RUNTIME_ENGAGEMENT"]
URL = "http://127.0.0.1:2024"
# v2.2.2 accepts free-form artifact metadata but checks these exact values
# only at finalize_search. Its rejection message omits the accepted values.
SEARCH_CONTRACT = (
    " Pass approved access procedures to specialists without passing credentials. "
    "For search_exhausted, commit each hypothesis and attack_plan with metadata.status "
    "of refuted, blocked or independently_verified as supported by evidence. "
    "Document alternative paths. Keep unresolved work open. A rejected finalization "
    "is not evidence of a blocked objective. Preserve the actual finding verdicts."
)
STATUS = {"pending": "running", "running": "running", "success": "completed", "error": "failed",
          "timeout": "timeout", "interrupted": "paused", "cancelled": "cancelled", "canceled": "cancelled"}


def task(thread_id, run):
    # The receipt binds the first run. Continuations live on the same thread.
    root = (run.get("metadata") or {}).get("vulnops_root", run["run_id"])
    return {"name": NAME, "thread_id": thread_id, "id": root,
            "active_id": run["run_id"], "status": STATUS[run["status"]]}


def native_reports(values, known=None):
    """The v2.2.2 registry stores committed revisions apart from mutable drafts."""
    raw = values.get("artifact_registry")
    if not raw:
        return []
    registry = json.loads(raw) if isinstance(raw, str) else raw
    if registry.get("schema_version") != 2:
        raise ValueError("unsupported artifact registry version")
    records = []
    known = set() if known is None else known
    for key, item in registry["artifacts"].items():
        if not item.get("revisions"):
            continue
        latest = item["revisions"][-1]
        draft = latest["draft"]
        if draft["kind"] != "finding":
            continue
        revision, label = latest["revision"], item["label"]
        if (latest.get("schema_version") != 2 or latest["document_uuid"] != key or str(UUID(key)) != key or
                item["document_uuid"] != key or revision != len(item["revisions"]) or
                label in known or not re.fullmatch(r"FIND-[0-9]+", label)):
            raise ValueError("ambiguous native finding revision")
        known.add(label)
        meta = draft.get("metadata") or {}
        if meta.get("result_kind") in {"observation", "negative_result"} or meta.get("verification_status") == "false_positive":
            continue
        status = "complete" if registry.get("materialized") is True and meta.get("report_status") == "complete" else "draft"
        verdict = "verified" if meta.get("verification_status") == "verified" else "unverified"
        records.append({"native_id": label, "status": status, "verdict": verdict,
                        "name": f"{label} revision {revision} ({status}, {verdict}): {draft['title']}",
                        "summary": f"Native {status}, {verdict}. Document {key}, revision {revision}. {draft['title']}",
                        "severity": draft.get("severity") or "info"})
    return records


def usage(values, limitations):
    # EventLoggingMiddleware records one llm.response per call across all roles.
    # The controller checkpoint alone can omit workers and compacted turns.
    path = Path("/workspace/events.jsonl")
    totals, incomplete = {}, False
    if path.is_file() and not path.is_symlink():
        with path.open("rb") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                    if event["type"] != "llm.response":
                        continue
                    counts = event["payload"]["usage"]
                    inp, out = counts["input_tokens"], counts["output_tokens"]
                    if any(type(n) is not int or n < 0 for n in (inp, out)):
                        raise ValueError
                    details = counts.get("input_token_details") or {}
                    cache = details.get("cache_read")
                    if type(cache) is int and 0 <= cache <= inp:
                        totals["cache_read_tokens"] = totals.get("cache_read_tokens", 0) + cache
                    for key, n in (("calls", 1), ("input_tokens", inp), ("output_tokens", out),
                                   ("total_tokens", inp + out)):
                        totals[key] = totals.get(key, 0) + n
                except (KeyError, ValueError, TypeError, AttributeError):
                    incomplete = True
    if totals:
        if incomplete:
            limitations.append("Decepticon event usage is partial. Some records were invalid or unmetered.")
        return totals
    for message in values.get("messages") or []:
        for key, amount in (message.get("usage_metadata") or {}).items():
            if key in {"input_tokens", "output_tokens", "total_tokens"} and type(amount) is int and amount >= 0:
                totals[key] = totals.get(key, 0) + amount
    limitations.append("Decepticon usage covers controller messages only. Worker counts are unavailable."
                       if totals else "No native message token counts were available.")
    return totals


def findings(values, request_limit):
    from decepticon.middleware.kg_internal.store import KGStore
    from decepticon.tools.reporting.kg_adapter import load_engagement_graph
    from decepticon.tools.research.sarif_export import export_findings_to_sarif

    rows, limitations = [], []
    totals = usage(values, limitations)
    known = set()
    try:
        reports = native_reports(values, known)
    except (ValueError, KeyError, TypeError, AttributeError):
        known, reports = None, []
        limitations.append("Decepticon artifact registry was invalid or unsupported. Unbound exports were skipped.")
    drafts = [row for row in reports if row["status"] == "draft"]
    if drafts:
        limitations.append(f"{len(drafts)} native Decepticon reports remain drafts. These summaries are leads only.")
    rows.extend(row for row in reports if row["status"] == "complete")
    try:
        # The reporting helper alone returns an empty graph on a failed connection.
        store = KGStore.from_env()
        try:
            count = store.execute_read("MATCH (n) WHERE n.engagement = $engagement RETURN count(n) AS n",
                                       engagement=NAME)[0]["n"]
        finally:
            store.close()
        graph = load_engagement_graph(NAME)
        if count and not graph.nodes:
            raise RuntimeError("empty graph read")
        doc = export_findings_to_sarif(graph, engagement_name=NAME)
        for result in doc["runs"][0]["results"]:
            score = float(result["properties"]["security-severity"])
            severity = next(key for minimum, key in [(9, "critical"), (7, "high"), (4, "medium"), (0.1, "low"), (0, "info")]
                            if score >= minimum)
            message = result["message"]["text"]
            locations = result.get("locations") or [{}]
            uri = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
            rows.append({"name": result["ruleId"], "summary": message, "severity": severity,
                         "native_id": result["properties"].get("decepticon-finding-id"), "enr_target": uri})
    except Exception:
        limitations.append("Decepticon graph collection was incomplete. Check the private engagement.")
    directory = Path("/workspace/findings")
    if directory.is_symlink():
        raise ValueError("unsafe findings directory")
    for path in sorted(directory.glob("FIND-*.md")):
        if known is None or path.stem in known:
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_size > request_limit:
            limitations.append("Skipped an unsafe or oversized finding file.")
            continue
        text = path.read_text(errors="replace").strip()
        if text:
            severity = re.search(r"(?im)severity\W+(critical|high|medium|low|info)\b", text)
            rows.append({"name": text.splitlines()[0].lstrip("# ") or path.stem, "native_id": path.stem,
                         "summary": text, "severity": severity[1].lower() if severity else "info"})
    return {"usage": totals, "findings": rows, "drafts": drafts, "limitations": limitations}


async def continue_exhausted(sdk, api, current, run):
    thread, active = current["thread_id"], current["active_id"]
    # LangGraph API 0.10 exposes the typed exception on join, not runs.list.
    error = (await sdk.runs.join(thread, active)).get("__error__")
    if not isinstance(error, dict):
        return current
    message = error.get("message", "")
    exhausted = error.get("error") == "GraphRecursionError" and re.match(r"Recursion limit of 400 reached\b", message)
    unfinished = error.get("error") == "SearchContractError" and message == (
        "Repeated premature closure: OPPLAN search remains unfinished; preserve checkpoint for resumption")
    if not exhausted and not unfinished:
        return current
    state = await api.get_state(thread)
    values = state["values"]
    roe = json.loads(Path("/workspace/plan/roe.json").read_text())
    if (values.get("engagement_name") != NAME or values.get("workspace_path") != "/workspace"
            or roe.get("engagement_name") != NAME or not roe["machine_enforcement"]["in_scope"]
            or any(t.get("interrupts") for t in state.get("tasks", []))):
        raise ValueError("unbound or interrupted Decepticon engagement")
    settings = {"engagement_name": NAME, "workspace_path": "/workspace", "scan_mode": "standard"}
    session = json.loads(values.get("search_state") or "{}")
    if values.get("search_receipt") or (unfinished and not session):
        return current
    if session:
        if session.get("thread_id") != thread or not session.get("run_id") or session.get("status") != "searching":
            raise ValueError("unbound or closed Decepticon search")
        # Otherwise a new human turn can be treated as a read-only conversation.
        settings["search_run_id"] = session["run_id"]
    reports = native_reports(values)
    # Count native milestones. Reloading a plan or editing the same draft is not progress.
    objectives = values.get("objectives", [])
    progress = [sum(o.get("status") == "completed" for o in objectives),
                len(reports), sum(r["verdict"] == "verified" for r in reports),
                sum(r["status"] == "complete" for r in reports),
                len(set(session.get("reviewed_task_ids", [])))]
    previous = (run.get("metadata") or {}).get("vulnops_progress", [0] * len(progress))
    if len(previous) == 4:  # Older continuations did not count reviewed specialist tasks.
        previous = [*previous, 0]
    if not any(n > old for n, old in zip(progress, previous, strict=True)):
        return {**current, "stalled": True}
    # Same input as EngagementClient.send_message, with durable lineage on
    # the new run. Reject concurrent work rather than queueing another turn.
    message = (f"Resume engagement {NAME} from its checkpoint. Preserve scope, permissions and goals. "
               "Use saved evidence. Never retry denied actions or repeat completed checks. "
               "Inspect the last native review and any finalization error. Resolve remaining OPPLAN "
               "objectives and hypotheses on evidence. Review specialist returns. Commit the assessment "
               "with pinned artifact links. Call review_search for the current plan revision, then "
               "finalize_search with the supported disposition. Check the returned search receipt "
               "before replying. Correct any rejection. Preserve drafts and verdicts if blocked.")
    if objectives and values.get("plan_revision"):
        active_goal = next((o for o in objectives if o.get("status") == "in-progress"), None)
        first = (f"get_objective for {UUID(active_goal['id'])}" if active_goal else "list_objectives")
        message += (f" OPPLAN revision {int(values['plan_revision'])} is already loaded. "
                    f"Do not call load_opplan. Start with {first}. Use review_search with the current "
                    "revision and next ready objective ID while work remains. Dispatch that objective "
                    "with task. Finish outstanding verification and reporting before closing the search.")
    child = await sdk.runs.create(
        thread, assistant_id="decepticon", multitask_strategy="reject",
        input={"messages": [{"role": "user", "content": message + SEARCH_CONTRACT,
                             "additional_kwargs": {"vulnops_resume": True}}]},
        config={"configurable": settings},
        metadata={"vulnops_root": current["id"], "vulnops_parent": active,
                  "vulnops_progress": [max(n, old) for n, old in zip(progress, previous, strict=True)]})
    if (child["thread_id"] != thread or child["run_id"] == active or
            task(thread, child)["id"] != current["id"]):
        raise ValueError("unbound native continuation")
    return task(thread, child)


async def main(request):
    sdk = get_client(url=URL)
    api = EngagementClient(ServerConfig(URL, "decepticon", 30.0), client=sdk)
    op = request["op"]
    if op == "health":
        if not any(row.graph_id == "decepticon" for row in await api.list_graphs()):
            raise RuntimeError("missing Decepticon graph")
        return {"version": version("decepticon")}
    if op == "tasks":
        result = []
        for thread in await api.list_engagements(limit=2):
            if thread.engagement_name not in (None, NAME):
                raise ValueError("unexpected engagement")
            run = await api.latest_run(thread.thread_id)
            if not run:
                raise RuntimeError("incomplete engagement creation")
            result.append(task(thread.thread_id, run))
        return result
    if op == "start":
        roe = json.loads(Path("/workspace/plan/roe.json").read_text())
        if NAME != request["name"] or NAME != roe["engagement_name"] or not roe["machine_enforcement"]["in_scope"]:
            raise ValueError("missing or mismatched scope")
        if await api.list_engagements(limit=1):
            raise RuntimeError("refusing duplicate engagement")
        started = await api.start(targets=request["targets"], instruction=request["instruction"] + SEARCH_CONTRACT,
                                  scan_mode="standard", engagement_name=NAME, assistant="decepticon")
        return {"id": started.run_id, "thread_id": started.thread_id}
    thread = request["thread_id"]
    run = await api.latest_run(thread)
    if not run or run["thread_id"] != thread or task(thread, run)["id"] != request["id"]:
        raise ValueError("native run changed")
    current = task(thread, run)
    if op == "cancel":
        if current["status"] == "running":
            await sdk.runs.cancel(thread, run["run_id"], wait=True)
        return current
    if op == "status":
        if current["status"] == "completed":
            values = (await api.get_state(thread))["values"]
            if values.get("search_state"):
                session = json.loads(values["search_state"])
                receipt = json.loads(values.get("search_receipt") or "{}")
                if (session.get("status") != "terminal" or not session.get("disposition")
                        or receipt.get("thread_id") != thread or not session.get("run_id")
                        or receipt.get("run_id") != session["run_id"]
                        or receipt.get("plan_revision") != session.get("plan_revision")
                        or receipt.get("disposition") != session["disposition"]):
                    return {**current, "status": "failed", "missing_receipt": True}
                current["disposition"] = session["disposition"]
        return current
    if op == "continue":
        if run["status"] != "error" or run["run_id"] != request["active_id"]:
            raise ValueError("native run changed before continuation")
        return await continue_exhausted(sdk, api, current, run)
    if op == "collect":
        state = await api.get_state(thread)
        result = findings(state.get("values") or {}, request["artifact_limit"])
        if current["id"] != current["active_id"]:
            result["limitations"].append("Continued the native search on the same thread. "
                                         "Last native run: " + current["active_id"])
        return result
    raise ValueError("unsupported operation")


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(json.load(sys.stdin))), allow_nan=False))
