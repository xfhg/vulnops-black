"""Executed via Compose exec inside the pinned Decepticon container. JSON on stdin/stdout."""
import asyncio
import json
import os
from importlib.metadata import version
from pathlib import Path
import re
import sys

from decepticon.mcp_server.config import ServerConfig
from decepticon.mcp_server.engagements import EngagementClient
from langgraph_sdk import get_client

NAME = os.environ["DECEPTICON_RUNTIME_ENGAGEMENT"]
URL = "http://127.0.0.1:2024"
STATUS = {"pending": "running", "running": "running", "success": "completed", "error": "failed",
          "timeout": "timeout", "interrupted": "paused", "cancelled": "cancelled", "canceled": "cancelled"}


def task(thread_id, run):
    return {"name": NAME, "thread_id": thread_id, "id": run["run_id"], "status": STATUS[run["status"]]}


def findings(values):
    from decepticon.middleware.kg_internal.store import KGStore
    from decepticon.tools.reporting.kg_adapter import load_engagement_graph
    from decepticon.tools.research.sarif_export import export_findings_to_sarif

    rows, limitations, usage = [], [], {}
    for message in values.get("messages") or []:
        for key, amount in (message.get("usage_metadata") or {}).items():
            if key in {"input_tokens", "output_tokens", "total_tokens"} and type(amount) is int:
                usage[key] = usage.get(key, 0) + amount
    if not usage:
        limitations.append("No native message token counts were available.")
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
            rows.append({"name": result["ruleId"], "summary": message[:4000], "severity": severity,
                         "native_id": result["properties"].get("decepticon-finding-id"), "enr_target": uri})
    except Exception:
        limitations.append("Decepticon graph collection was incomplete. Check the private engagement.")
    directory = Path("/workspace/findings")
    if directory.is_symlink():
        raise ValueError("unsafe findings directory")
    for path in sorted(directory.glob("FIND-*.md")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            limitations.append("Skipped an unsafe or oversized finding file.")
            continue
        if len(rows) >= 128:
            limitations.append("Decepticon finding limit reached.")
            break
        text = path.read_text(errors="replace").strip()
        if text:
            severity = re.search(r"(?im)severity\W+(critical|high|medium|low|info)\b", text)
            rows.append({"name": text.splitlines()[0].lstrip("# ")[:200] or path.stem, "native_id": path.stem,
                         "summary": text[:4000], "severity": severity[1].lower() if severity else "info"})
    return {"usage": usage, "findings": rows, "limitations": limitations}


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
        started = await api.start(targets=request["targets"], instruction=request["instruction"],
                                  scan_mode="standard", engagement_name=NAME, assistant="decepticon")
        return {"id": started.run_id, "thread_id": started.thread_id}
    thread = request["thread_id"]
    run = await api.latest_run(thread)
    if not run or run["run_id"] != request["id"]:
        raise ValueError("native run changed")
    current = task(thread, run)
    if op == "cancel":
        if current["status"] == "running":
            await sdk.runs.cancel(thread, request["id"], wait=True)
        return current
    if op == "status":
        return current
    if op == "collect":
        state = await api.get_state(thread)
        return findings(state.get("values") or {})
    raise ValueError("unsupported operation")


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(json.load(sys.stdin))), allow_nan=False))
