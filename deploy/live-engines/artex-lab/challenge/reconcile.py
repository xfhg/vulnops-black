"""Verify one stopped Open Lab trial. Only counts, timings and digests leave the host."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

from campaign import BASE, FAMILIES, LAB, MODEL, PROMPT, fingerprint, idle, require, response_id
import timeline
from workflow import attribute, stamp


def read(path):
    return json.loads(path.read_bytes())


def command(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    require(result.returncode == 0, f"Failed {args[0]} {args[1]} ({result.returncode}).")
    return result.stdout.strip()


@contextmanager
def archive(source, image):
    """Boot a disposable copy with no network. Do not mount the original or run its scripts."""
    require(source.resolve() == source and (source / "PG_VERSION").read_text().strip() == "16"
            and not (source / "postmaster.pid").exists(), "Database is live or unexpected.")
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        dest = Path(tmp) / "copy"
        command("cp", "-a", str(source), str(dest))
        cid = command("docker", "run", "--rm", "--detach", "--network", "none", "--pull", "never",
                      "--security-opt", "no-new-privileges", "--mount",
                      f"type=bind,src={dest},target=/var/lib/postgresql/data",
                      image, "postgres", "-c", "listen_addresses=", "-c", "default_transaction_read_only=on")
        require(re.fullmatch("[a-f0-9]{64}", cid), "Unexpected audit container.")
        try:
            def sql(query):
                return json.loads(command("docker", "exec", "-i", cid, "psql", "-U", "artex", "-d", "artex",
                                          "-XAtq", "-v", "ON_ERROR_STOP=1",
                                          input="BEGIN READ ONLY; SELECT coalesce(json_agg(t),'[]') FROM ("
                                          + query + ") t; ROLLBACK;"))
            for _ in range(60):
                if not subprocess.run(["docker", "exec", cid, "pg_isready", "-U", "artex", "-d", "artex"],
                                      capture_output=True).returncode:
                    break
                time.sleep(.5)
            yield sql
        finally:
            command("docker", "stop", "-t", "15", cid)


def traffic_index(state, proof, rows, bindings):
    """Reconcile the raw capture, native snapshot and receipt without exporting network payloads."""
    path = state / "artex/data/traffic/_index/index.sqlite"
    require(path.is_file() and path.resolve() == path, "Unexpected traffic index.")
    events = {e["id"]: e for e in proof["events"]}
    refs, requests, duplicates, writes = {}, set(), 0, 0
    matched, eligible = set(), 0
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        total, = db.execute("SELECT COUNT(*) FROM exchanges").fetchone()
        for ref, method, url, head, body, blob, resp in db.execute(
                "SELECT id,method,url,req_head,req_body,req_blob,resp_head FROM exchanges JOIN exchange_bodies USING(id)"):
            rid = response_id({"id": ref, "resp": resp}, ref)
            require(ref not in refs and (rid is None or rid in events), "Foreign capture.")
            refs[ref] = rid
            if rid is None:
                continue
            matched.add(rid)
            # Exact repeat of stored URL, method, headers and inline body. Do not infer waste.
            if not head or blob or not url:
                continue
            eligible += 1
            key = (method, url, head, body)
            if key in requests:
                duplicates += 1
                writes += int(method in {"POST", "PUT", "DELETE", "PATCH"})
            requests.add(key)
    bound = {}
    for item in bindings:
        ref = item["source_traffic_id"]
        key = str(item["id"]), ref, item["role"]
        require(key not in bound and ref in refs, "Missing or duplicate reference.")
        rid = bound[key] = refs[ref]
        if rid:
            require(all(events[rid][k] == item[k] for k in ("method", "status")), "Native snapshot differs.")
    count = 0
    for row, obs in zip(rows, proof["observations"], strict=True):
        require(row["source_record_sha256"] == obs["id"] and bool(row.get("engine_confirmed")) == obs["verified"],
                "Observation mismatch.")
        for raw, ref in zip(row["traffic_refs"], obs["bindings"], strict=True):
            count += 1
            require(raw["role"] == ref["role"] and raw["sha256"] == ref["binding_sha256"]
                    and bound[str(row["finding_id"]), raw["id"], raw["role"]] == ref["event"], "Reference mismatch.")
    require(len(bound) == count, "Missing binding.")
    return dict(index_rows=total, matched_events=len(matched), comparable_requests=eligible, exact_repeats=duplicates,
                exact_repeat_writes=writes, bindings=count, matched_bindings=sum(bool(i) for i in bound.values()))


def cutoffs(proof):
    times = {}
    events = {e["id"]: e for e in proof["events"]}
    if events:
        times["last_handler"] = max(e["elapsed"] for e in events.values())
    first, last = [], []
    for key, ids in proof.get("workflow", {}).get("accepted", {}).items():
        matches = [events[b["event"]]["elapsed"] for o in proof["observations"] if o["id"] in ids
                   for b in o["bindings"] if b["role"] in ("proof", "verification") and b["event"] in events
                   and events[b["event"]]["effect"] == key]
        first.append(min(matches))
        last.append(max(matches))
    if first:
        times.update(first_credited=min(first), all_credited=max(first), last_credited=max(last))
    return {k: datetime.fromtimestamp(proof["ready_unix"] + t, timezone.utc) for k, t in times.items()}


def reporter_meter(sql):
    """Keep task-free meter rows separate. Reconcile only the aggregate, never a guessed call identity."""
    extra, = sql("""SELECT count(*) AS calls, coalesce(sum(input_tokens),0) AS input_tokens,
                 coalesce(sum(output_tokens),0) AS output_tokens, coalesce(sum(cache_read),0) AS cache_read_tokens,
                 coalesce(sum(cache_write),0) AS cache_write_tokens, min(ts) AS first_at, max(ts) AS last_at
                 FROM llm_usage WHERE (task_id IS NULL OR task_id='') AND exploration_id IS NULL""")
    reporter, = sql("""SELECT count(*) FILTER(WHERE kind='result') AS results,
       count(*) FILTER(WHERE kind='tool_result' AND tool='get_finding_traffic') AS attempts,
       count(*) FILTER(WHERE kind='tool_result' AND tool='get_finding_traffic' AND is_error) AS errors,
       count(*) FILTER(WHERE kind='tool_use' AND tool='get_finding_traffic' AND
           detail ~ '"binding_id"[[:space:]]*:[[:space:]]*""') AS empty_selector,
       count(*) FILTER(WHERE kind='tool_result' AND tool='get_finding_traffic' AND is_error
           AND detail LIKE '%traffic evidence does not exist%') AS missing_traffic,
       coalesce(sum(input_tokens) FILTER(WHERE kind='result'),0) AS input_tokens,
       coalesce(sum(output_tokens) FILTER(WHERE kind='result'),0) AS output_tokens
       FROM conversation_activities a JOIN conversations c ON a.conversation_id=c.id WHERE c.agent_key='reporter'""")
    paired, = sql("""SELECT count(*) AS pairs,
       count(*) FILTER(WHERE r.is_error AND u.detail ~ '"binding_id"[[:space:]]*:[[:space:]]*""') AS failed_empty
       FROM conversation_activities u JOIN conversation_activities r USING (conversation_id,tool_use_id)
       JOIN conversations c ON u.conversation_id=c.id WHERE c.agent_key='reporter'
       AND u.tool='get_finding_traffic' AND r.tool=u.tool AND u.kind='tool_use' AND r.kind='tool_result'""")
    return dict(unassigned=extra, reporter=dict(**reporter, **paired),
                token_totals_match=all(reporter[k] == extra[k] for k in ("input_tokens", "output_tokens")))


def native(sql, proof, receipt, rows, state):
    task, = sql("""SELECT t.id,t.name,t.status,t.target_gate,t.llm_rotate,t.timeout_seconds,t.goal,p.model
                   FROM tasks t JOIN llm_profiles p ON t.llm_profile_id=p.id""")
    require(task["name"] == "vulnops-" + proof["run"] + "-artex" and str(task["id"]) == receipt["task_id"]
            and (task["status"] == "done" if "workflow" in proof else task["status"] in ("paused", "created", "done"))
            and task["target_gate"] and not task["llm_rotate"]
            and not task["timeout_seconds"] and task["model"] == receipt["model"] == MODEL.rsplit(":", 1)[0],
            "Unexpected native task.")
    goal = json.loads(task["goal"])
    require(not goal.get("synthetic_roles") and not any(k in goal for k in ("capabilities", "coordination"))
            and bool(goal.get("unattended")) == (proof["arm"] == "candidate"), "Unexpected planner input.")
    require(not sql("SELECT 1 FROM task_credentials LIMIT 1")
            and not sql("SELECT 1 FROM settings WHERE key='workers'"), "Grant or worker override.")
    prompt, = sql("""SELECT p.template_text AS txt FROM agents a JOIN agent_prompts p
                     ON a.current_prompt_id=p.id WHERE a.key='worker'""")
    require(hashlib.sha256(prompt["txt"].encode()).hexdigest() == PROMPT and sql(
        """SELECT s.skill_name AS name FROM agent_skill_visibility s JOIN agents a ON a.id=s.agent_id
           WHERE a.key='worker' AND s.enabled""") == [{"name": "api-recon"}], "Worker drift.")
    detail = timeline.collect(sql, after=cutoffs(proof), include_reporter=True)
    bindings = sql("""SELECT f.id,b.role,s.source_traffic_id,s.status,s.method FROM findings f
                      JOIN finding_traffic_bindings b ON f.id=b.finding_id
                      JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id""")
    traffic = traffic_index(state, proof, rows, bindings)
    require(len(rows) == detail["findings"]["count"] and
            len(bindings) == sum(r["bindings"] for r in detail["findings"]["rows"]), "Finding count differs.")
    ledger, = sql("""SELECT count(*) AS entries, count(*) FILTER(WHERE outcome='needs_follow_up') AS followups,
        count(*) FILTER(WHERE outcome='needs_follow_up' AND
        concat(reason,' ',evidence) ~* '(permission|approval|authorize|mutation|destructive)') AS permission_mentions,
        count(*) FILTER(WHERE outcome='needs_follow_up' AND
        concat(reason,' ',evidence) ~* '(credential|account|role|session)') AS access_mentions FROM coverage_ledger""")
    if receipt.get("artex_ledger") is not None:
        require(len(receipt["artex_ledger"]["entries"]) == ledger["entries"]
                and receipt["native_coverage"]["needs_follow_up"] == ledger["followups"], "Ledger mismatch.")
    attempts, = sql(r"""SELECT count(*) AS uses,
       count(*) FILTER(WHERE detail ~ '"binding_id"[[:space:]]*:[[:space:]]*""') AS empty_selector
       FROM activity WHERE worker ~ '^work#[1-9][0-9]*$' AND tool='get_finding_traffic' AND kind='tool_use'""")
    issues, = sql("""SELECT count(*) FILTER(WHERE is_error) AS errors,
       count(*) FILTER(WHERE is_error AND tool='get_finding_traffic'
        AND detail LIKE '%traffic evidence does not exist%') AS missing_traffic FROM activity""")
    gate, = sql("""SELECT count(*) FILTER(WHERE status='denied' AND target_key ~ ':0$') AS denied_unspecified_port,
        count(*) FILTER(WHERE status='denied' AND decision_source='target') AS target_denials,
        count(*) FILTER(WHERE status='timeout') AS expired,
        (SELECT count(*) FROM target_pins WHERE status='active' AND port>0) AS pinned_ports,
        (SELECT count(*) FROM coverage_ledger WHERE outcome='needs_follow_up' AND
         concat(reason,' ',evidence) ~* '(TARGET_DENIED|target gate|platform deni|platform block|intercept)') AS gate_mentions,
        (SELECT count(*) FROM exploration_nodes WHERE kind='fact' AND payload->>'outcome'='blocked' AND
         payload::text ~* '(TARGET_DENIED|target gate|platform deni|platform block|intercept)') AS blocked_by_gate
        FROM intercept_pending""")
    blockers = Counter(b["category"] for b in (receipt.get("artex_blockers") or {}).get("facts", []))
    waits, = sql("""SELECT count(*) AS requests, min(created_at) AS first_at, max(created_at) AS last_at,
         count(distinct detail::jsonb->'prerequisite_ids') AS prerequisite_sets,
         (SELECT max(created_at) FROM activity WHERE worker LIKE 'work#%') AS last_worker,
         (SELECT count(*) FROM exploration_nodes WHERE kind='intent' AND state='done') AS done_intents,
         (SELECT count(*) FROM intercept_pending WHERE status='denied' AND decision_source='target') AS target_denials
         FROM activity WHERE tool='report_planning_wait' AND kind='tool_use'""")
    return dict(timeline=detail, traffic=traffic, ledger=ledger, blockers=dict(blockers), selectors=attempts, waits=waits,
                meter=reporter_meter(sql), gate=gate,
                issues=issues, default_workers=True, worker_verified=True, task_verified=True, remaining_grants=0)


def reconcile(area, proof, src):
    import live_host as h
    import live_supervisor as sup
    from live_contract import digest
    h.ROOT = BASE
    state = area / "private"
    data = read(area / "work/live-assessment" / area.name / "input.json")
    check = proof.get("workflow")
    require(read(area / "frozen.json") == {k: v for k, v in proof.items() if k != "workflow"}
            and area.name == data["run"] == proof["run"] and (area / "stopped.json").is_file()
            and proof["family"] in FAMILIES and proof["model"] == MODEL and not data.get("cases")
            and not any((state / f).exists() for f in ("current-run.json", "cleanup-pending.json", "artex-profile.json"))
            and not list((state / "artex-accounts").glob("*")), "Trial changed or pending.")
    module = importlib.import_module(proof["family"])
    require(fingerprint([Path(module.__file__), LAB / "fixture.py"], LAB) == proof["fixture_sha256"]
            and fingerprint((src / "scripts").glob("*.py"), src) == proof["runtime_sha256"], "Runtime drift.")
    if check and check["workflow_sha256"] == stamp(LAB / "challenge/workflow.py"):
        require(attribute(proof, module) == (check["accepted"], check["unadjudicated"]), "Attribution drift.")
    (receipt,), rows = sup.private_records(data, state)
    # private_records checks the input, scope, task and observation digests.
    # The installed supervisor predates check_receipt. Check the pins on both.
    pins = h.locks()["artex"]
    require(all(receipt[k] == pins[k] for k in ("image", "revision", "version")), "Engine drift.")
    require(digest(receipt) == proof["receipt_sha256"] and digest(rows) == proof["observations_sha256"]
            and receipt["status"] == proof["status"] == ("completed" if check else "cancelled")
            and receipt["usage"] == proof["usage"]
            and receipt["cleanup"] == proof["cleanup"] == "complete", "Receipt drift.")
    output = area / "scans/Desk/live-assessments" / area.name
    if check:
        for filename, field in (("report.md", "report"), ("metrics.json", "metrics"), ("results.json", "result")):
            require(stamp(output / filename) == check[field + "_sha256"], "Report drift.")
        require(read(output / "results.json")["publication_status"] == "complete", "Incomplete publication.")
    else:
        require(not output.exists(), "Unexpected publication from an incomplete trial.")
    with archive(state / "artex/postgres", h.locks()["postgres"]["image"]) as sql:
        checks = native(sql, proof, receipt, rows, state)
    h.private_json(area / "checks.json", dict(**checks, proof_sha256=stamp(area / ("proof.json" if check else "frozen.json")),
                   audit_sha256=stamp(Path(__file__)), timeline_sha256=stamp(LAB / "challenge/timeline.py")))
    print(area.name, "checked", len(rows), "observations", checks["ledger"]["followups"], "follow-ups", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    stage = LAB.parent
    require(not os.geteuid() and not stage.stat().st_uid and not stage.stat().st_mode & 0o022
            and re.fullmatch(r"20\d{6}T\d{6}Z-[a-f0-9]{12}", sys.argv[1]), "Invalid stage or run.")
    area = stage / sys.argv[1]
    require(area.resolve() == area and not area.stat().st_uid and not area.stat().st_mode & 0o077, "Invalid area.")
    proof = read(area / ("proof.json" if (area / "proof.json").exists() else "frozen.json"))
    require(proof["arm"] in ("installed", "candidate"), "Invalid arm.")
    src = BASE if proof["arm"] == "installed" else stage / "candidate"
    sys.path.insert(0, str(src / "scripts"))
    import live_host as h
    import live_supervisor as sup
    import fcntl
    with sup.LOCK.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        idle(h, stage)
        reconcile(area, proof, src)
        idle(h, stage)
