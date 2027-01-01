"""Read-only ARTEX 0.7.1 diagnostics. No native record establishes independent proof."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import re

from live_api import APIError, TaskMismatch, identifier
from live_contract import digest


SKILLS = ("api-recon", "api-security")
CALL_LIMIT = 200  # RecentSkillCalls silently resets larger requests to 50.
PAGE_SIZE = 500
OUTCOMES = {"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}
STATES = {"complete", "in_progress", "paused", "timeout", "budget", "aborted"}
BLOCKER = re.compile(r"\[blocked-prerequisite:(account|role|approval|other)\]")
# Worker labels are arbitrary text. Only publish known labels and their spellings.
CLASSES = {
    "idor", "bola", "bfla", "authentication_bypass", "authorization_bypass",
    "information_disclosure", "access_control", "broken_access_control", "authorization",
    "authentication", "mass_assignment", "business_logic", "privilege_escalation",
    "race_condition", "session_management", "rate_limiting", "tenant_isolation",
    "sqli", "sql_injection", "ssrf", "xss", "csrf", "rce", "path_traversal",
}


def _owned(row, tid):
    # The pinned task endpoints omit task_id. The supervisor checks ownership
    # before and after the task-scoped reads. Reject any conflicting metadata.
    if (not isinstance(row, dict) or str(row.get("task_id", tid)) != tid
            or row.get("inherited") or row.get("source_task_id")):
        raise ValueError("foreign ARTEX record")


def _identity(row, tid):
    _owned(row, tid)
    label, surface = row["risk_area"], row.get("surface", "")
    if not isinstance(label, str) or not label.strip() or not isinstance(surface, str):
        raise ValueError("invalid ARTEX coverage key")
    normalized = label.lower().replace(" ", "_").replace("-", "_")
    fields = {"record_sha256": digest(row), "risk_area_sha256": digest(label)}
    if label.isascii() and normalized in CLASSES:
        fields.update(risk_area=label, risk_class=normalized)
    if surface:
        fields["surface_sha256"] = digest(surface)
    return (surface, label), fields


def _coverage(client, tid):
    doc = client.request("GET", f"/api/tasks/{tid}/coverage")
    _owned(doc, tid)
    end = doc["completeness"]
    if (doc["enabled"] is not True or end["state"] not in STATES
            or end["complete"] is not (end["state"] == "complete")
            or not all(isinstance(doc[k], list) for k in ("entries", "gaps", "unexamined"))
            or len(doc["entries"]) > 2000):  # MaxCoverageRowsPerTask in ARTEX 0.7.1.
        raise ValueError("unavailable ARTEX coverage")
    # Validate the native gap list against BuildCoverageLedger. A missing list
    # or partial response must never yield a report with zero follow-ups.
    entries, seen, expected = [], set(), Counter()
    for row in doc["entries"]:
        key, entry = _identity(row, tid)
        status = row["outcome"]
        if not key[0].strip() or key in seen or status not in OUTCOMES:
            raise ValueError("invalid ARTEX coverage row")
        seen.add(key)
        entry["status"] = status
        if "intent_id" in row:
            entry["intent_id"] = identifier(row["intent_id"])
        for field in ("evidence", "reason"):
            if not isinstance(row[field], str):
                raise ValueError("invalid ARTEX coverage text")
            if row[field].strip():
                entry[field + "_sha256"] = digest(row[field])
        if status == "needs_follow_up":
            expected[key, status] += 1
        elif status == "no_issue_found" and "evidence_sha256" not in entry:
            expected[key, "missing_evidence"] += 1
        elif status in {"ruled_out", "not_applicable"} and "reason_sha256" not in entry:
            expected[key, "missing_reason"] += 1
        entries.append(entry)
    for label in doc["unexamined"]:
        expected[("", label), "unrecorded_risk_class"] += 1
    gaps, actual, counts = [], Counter(), Counter()
    for row in doc["gaps"]:
        key, gap = _identity(row, tid)
        kind = row["kind"]
        actual[key, kind] += 1
        counts[kind] += 1
        gaps.append({**gap, "kind": kind})
    if actual != expected:
        raise ValueError("inconsistent ARTEX gaps")
    return {"artex_ledger": {"task_id": tid, "state": end["state"], "entries": entries},
            "native_diagnostics": gaps,
            "native_coverage": {"needs_follow_up": counts["needs_follow_up"],
                                "unrecorded_risk_class": counts["unrecorded_risk_class"],
                                "agent_recorded_no_coverage": 0,
                                "other": counts["missing_reason"] + counts["missing_evidence"]}}


def _calls(client, tid, name):
    # ARTEX filters on skill and found=true, but returns a global window.
    doc = client.request("GET", f"/api/skills/{name}/usage?limit={CALL_LIMIT}")
    _owned(doc, tid)
    calls = doc["calls"]
    if not isinstance(calls, list) or len(calls) > CALL_LIMIT:
        raise ValueError("invalid ARTEX usage window")
    worker = other = 0
    for call in calls:
        if (type(call["task_id"]) is not int or not isinstance(call["agent_key"], str)
                or call.get("skill", name) != name or call.get("found", True) is not True):
            raise ValueError("invalid ARTEX skill call")
        if str(call["task_id"]) == tid:
            if call["agent_key"] == "worker":
                worker += 1
            else:
                other += 1
    return {"worker": worker, "other": other, "window_full": len(calls) == CALL_LIMIT}


def _blockers(client, tid):
    # Unlike the graph, explorationNodes excludes inherited nodes. Its search
    # matches any payload field, so require a worker-written blocked outcome.
    page = client.request("GET", f"/api/exploration/nodes?task={tid}&kind=fact&state=confirmed&q=blocked&page=1&size=200")
    _owned(page, tid)
    if (not isinstance(page["items"], list) or type(page["total"]) is not int
            or page["total"] != len(page["items"]) or page["total"] > 200):
        raise ValueError("incomplete ARTEX blocker history")
    facts = []
    for row in page["items"]:
        _owned(row, tid)
        if row["type"] != "fact" or row["state"] != "confirmed":
            raise ValueError("unexpected ARTEX fact")
        if not re.fullmatch(r"work#[1-9][0-9]*", row["origin"]):
            continue
        payload = json.loads(row["payload"])
        _owned(payload, tid)
        if payload.get("outcome") != "blocked":
            continue
        marker = BLOCKER.match(payload["summary"])
        facts.append({"fact_id": identifier(row["id"]), "category": marker[1] if marker else "unspecified"})
    return {"task_id": tid, "facts": facts}


def _traffic_result(counts, item):
    """Count tool results. Never inspect tool arguments or error text."""
    kind, tool = item.get("kind"), item.get("tool")
    if not isinstance(kind, str) or not kind.strip():
        counts["missing_fields"] = 1
    elif kind != "tool_result":
        return  # Model output and tool_use do not interrupt a sequence of results.
    elif not isinstance(tool, str) or not tool.strip():
        counts["missing_fields"] = 1
    elif tool == "get_finding_traffic":
        counts["attempts"] += 1
        if item.get("is_error") is True:
            counts["errors"] += 1
            counts["run"] += 1
            counts["longest_error_run"] = max(counts["longest_error_run"], counts["run"])
            return
        if item.get("is_error") is not False:
            counts["missing_fields"] = 1
    counts["run"] = 0  # Other results, successes and unknown events break the run.


def _traffic_summary(groups, sequence_gap):
    # In partial histories positive observations are lower bounds. Never turn
    # an unobservable quantity into a clean zero.
    missing = any(c["missing_fields"] for c in groups)
    zero = None if missing or sequence_gap else 0
    return {"attempts": sum(c["attempts"] for c in groups) or zero,
            "errors": sum(c["errors"] for c in groups) or zero,
            "longest_error_run": max((c["longest_error_run"] for c in groups), default=0) or zero,
            "missing_fields": missing, "sequence_gap": sequence_gap}


def _activity(client, tid):
    # Without an intent filter ActivityList returns this task only. Retain
    # worker event windows, never summaries, tool inputs or model messages.
    cursor, windows, lookups, gaps = 0, {}, defaultdict(Counter), 0
    other = defaultdict(Counter)
    for _ in range(20):
        page = client.request("GET", f"/api/exploration/activity?task={tid}&since={cursor}&limit={PAGE_SIZE}")
        _owned(page, tid)
        items = page["items"]
        if not isinstance(items, list) or len(items) > PAGE_SIZE:
            raise ValueError("invalid ARTEX activity page")
        for item in items:
            _owned(item, tid)
            if type(item["seq"]) is not int or item["seq"] <= cursor:
                raise ValueError("invalid ARTEX activity sequence")
            # seq is a shared BIGSERIAL, not a per-task row number. A gap
            # need not mean a lost page, but cannot prove consecutive errors.
            if cursor and item["seq"] != cursor + 1:
                gaps += 1
            cursor = item["seq"]
            worker = re.fullmatch(r"work#[1-9][0-9]*", item["worker"])
            # The planner and reporting agents can perform the same lookup.
            # Keep their arbitrary labels in memory only, outside worker windows.
            key = item["worker"], identifier(item["intent_id"]) if worker else str(item.get("intent_id", ""))
            counts = (lookups if worker else other)[key]
            if counts["gaps"] != gaps:
                counts["run"] = 0
                counts["gaps"] = gaps
            _traffic_result(counts, item)
            if not worker:
                continue
            when = datetime.fromisoformat(item["ts"])
            if when.tzinfo is None:
                raise ValueError("missing ARTEX time zone")
            ts = when.astimezone(timezone.utc).isoformat(timespec="microseconds")
            window = windows.setdefault(key, {"worker": key[0], "intent_id": key[1],
                                              "first_event": ts, "last_event": ts, "events": 0})
            window["first_event"] = min(ts, window["first_event"])
            window["last_event"] = max(ts, window["last_event"])
            window["events"] += 1
        if type(page["cursor"]) is not int or page["cursor"] != cursor:
            raise ValueError("invalid ARTEX activity cursor")
        if len(items) < PAGE_SIZE:
            break
    else:
        raise ValueError("ARTEX activity exceeds collection budget")
    # Count distinct workers with overlapping windows, not concurrent CPU use.
    # The API rounds to seconds. Touching endpoints alone do not prove overlap.
    events = [(w[k], delta, w["worker"]) for w in windows.values() if w["first_event"] < w["last_event"]
              for k, delta in (("first_event", 1), ("last_event", -1))]
    peak, active = int(bool(windows)), Counter()
    for _, delta, worker in sorted(events):
        active[worker] += delta
        if active[worker] == 0:
            del active[worker]
        peak = max(peak, len(active))
    for key, window in windows.items():
        window["traffic_lookups"] = _traffic_summary([lookups[key]], bool(gaps))
    return {"task_id": tid, "windows": list(windows.values()), "peak_overlapping_workers": peak,
            "other_traffic_lookups": _traffic_summary(other.values(), bool(gaps)),
            "traffic_lookups": _traffic_summary(lookups.values(), bool(gaps))}


def _nodes(client, tid):
    """The paged node board excludes inherited rows. The graph endpoint does not."""
    nodes, edges, total = {}, set(), None
    for number in range(1, 11):
        page = client.request("GET", f"/api/exploration/nodes?task={tid}&kind=fact,intent&page={number}&size=200")
        _owned(page, tid)
        if total is None:
            total = page["total"]
        if (any(type(page[k]) is not int for k in ("total", "page", "size"))
                or not 0 <= total <= 2000 or page["total"] != total
                or page["page"] != number or page["size"] != 200
                or not isinstance(page["items"], list) or not isinstance(page["edges"], list)
                or len(page["items"]) != min(200, total - len(nodes))):
            raise ValueError("incomplete ARTEX node history")
        for item in page["items"]:
            _owned(item, tid)
            node = identifier(item["id"])
            if (node in nodes or item["type"] not in ("intent", "fact")
                    or not isinstance(item["origin"], str) or not isinstance(item["state"], str)):
                raise ValueError("invalid ARTEX node")
            payload = json.loads(item["payload"])
            _owned(payload, tid)
            nodes[node] = (item["type"], item["state"], item["origin"], payload)
        for edge in page["edges"]:
            _owned(edge, tid)
            if edge["rel"] in ("yields", "derived_from"):
                edges.add((identifier(edge["src"]), edge["rel"], identifier(edge["dst"])))
        if len(nodes) == total:
            return nodes, edges
    raise ValueError("ARTEX node history exceeds collection budget")


def _capabilities(nodes):
    """Native verified means ARTEX accepted a reference. It is not independent proof."""
    records, links = {}, []
    counts = dict.fromkeys(("held", "required", "closed", "verified"), 0)
    intents = dict.fromkeys(("planner", "with_gains", "with_consumes", "unresolved_references"), 0)
    for node, (kind, state, origin, payload) in nodes.items():
        if (kind, state, origin, payload.get("subtype")) != ("fact", "confirmed", "planner", "capability"):
            continue
        status, verified = payload["status"], payload["verified"]
        proofs, traffic = payload.get("proving_ids", []), payload.get("traffic_refs", [])
        if (status not in ("held", "required", "closed")
                or not isinstance(proofs, list) or not isinstance(traffic, list)
                or verified is not (status == "held" and bool(proofs or traffic))):
            raise ValueError("invalid ARTEX capability")
        counts[status] += 1
        counts["verified"] += int(verified)
        records[node] = (status, verified)
    for node, (kind, _, origin, payload) in nodes.items():
        if kind != "intent" or origin != "planner":
            continue
        intents["planner"] += 1
        for relation in ("gains", "consumes"):
            refs = payload.get(relation, [])
            if not isinstance(refs, list):
                raise ValueError("invalid ARTEX intent dependencies")
            intents["with_" + relation] += int(bool(refs))
            seen = set()
            for ref in refs:
                # ARTEX also accepts free-form {verb, object} descriptions.
                # Only a prior local fact ID establishes an explicit link.
                key = str(ref).strip() if type(ref) in (str, int) else None
                if key is None or key not in records or int(key) >= int(node):
                    intents["unresolved_references"] += 1
                    continue
                if key in seen:
                    continue
                seen.add(key)
                status, verified = records[key]
                links.append({"intent_id": node, "capability_id": key, "relation": relation,
                              "status": status, "verified": verified})
                if len(links) > 4000:
                    raise ValueError("ARTEX dependency history exceeds collection budget")
    return {"capabilities": counts, "intents": intents, "links": links}


def _blocked_work(nodes, edges, blockers, activity):
    """Compare exact worker reports in memory. Publish only aggregate counts."""
    if blockers is None:
        return None
    producers, parents = defaultdict(set), defaultdict(set)
    for src, relation, dst in edges:
        if relation == "yields" and src in nodes and nodes[src][0] == "intent":
            producers[dst].add(src)
        elif relation == "derived_from":
            parents[dst].add(src)
    blocked = {node: (origin, payload) for node, (kind, state, origin, payload) in nodes.items()
               if kind == "fact" and state == "confirmed" and re.fullmatch(r"work#[1-9][0-9]*", origin)
               and payload.get("outcome") == "blocked"}
    if set(blocked) != {f["fact_id"] for f in blockers["facts"]}:
        return None  # The two snapshots disagree.
    windows = {(w["worker"], w["intent_id"]): (w["first_event"], w["last_event"])
               for w in activity["windows"]} if activity else {}
    counts = dict.fromkeys(("repeated_facts", "linked_retries", "same_evidence", "changed_evidence",
                            "unknown_evidence", "unclassified"), 0)
    seen, pairs, missing_window = defaultdict(dict), set(), False
    for fact in sorted(blocked, key=int):
        worker, payload = blocked[fact]
        if not all(isinstance(payload.get(k, ""), str) for k in ("summary", "evidence", "revisit_condition", "test_dimension")):
            return None
        summary = payload["summary"].strip()
        revisit = payload.get("revisit_condition", "").strip()
        if (not BLOCKER.sub("", summary, count=1).strip() or not revisit or len(producers[fact]) != 1
                or int(next(iter(producers[fact]))) >= int(fact)):
            counts["unclassified"] += 1
            continue
        intent, = producers[fact]
        assets = nodes[intent][3].get("asset_ids", [])
        if not isinstance(assets, list):
            return None
        group = (summary, revisit, payload.get("test_dimension", ""), tuple(sorted(map(identifier, assets))))
        previous = seen[group]
        counts["repeated_facts"] += int(bool(previous))
        # A second fact alone is not a retry. Require a later intent explicitly
        # derived from the previous blocker and count that new intent once.
        prior = parents[intent].intersection(previous)
        if prior and not any(i == intent for _, i in previous.values()):
            old = max(prior, key=int)
            if int(old) < int(intent) < int(fact):
                counts["linked_retries"] += 1
                before, after = (blocked[k][1].get("evidence", "").strip() for k in (old, fact))
                if not before or not after:
                    counts["unknown_evidence"] += 1
                else:
                    counts["same_evidence" if before == after else "changed_evidence"] += 1
        for other, prior_intent in previous.values():
            if other == worker or prior_intent == intent:
                continue
            left, right = windows.get((worker, intent)), windows.get((other, prior_intent))
            if left is None or right is None:
                missing_window = True
            elif max(left[0], right[0]) < min(left[1], right[1]):
                pairs.add(tuple(sorted((intent, prior_intent))))
        previous[fact] = (worker, intent)
    return {**counts, "overlapping_pairs": None if missing_window or activity is None else len(pairs)}


def _work(client, tid, evidence):
    nodes, edges = _nodes(client, tid)
    repeats = _sample(_blocked_work, nodes, edges, evidence.get("artex_blockers"), evidence.get("artex_activity"))
    return {"task_id": tid, **_capabilities(nodes), "blocked_work": repeats}


def _sample(read, *args):
    try:
        return read(*args)
    except (TaskMismatch, InterruptedError):
        raise
    except (APIError, OSError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        # Optional evidence never masks a finding or copies an HTTP error body.
        return None


def collect_artex_evidence(client, task_id):
    """Call between supervisor task ownership checks, before native teardown."""
    tid = identifier(task_id)
    evidence = _sample(_coverage, client, tid) or {}
    evidence["artex_skills"] = {"task_id": tid, **{name: _sample(_calls, client, tid, name) for name in SKILLS}}
    for key, read in (("artex_blockers", _blockers), ("artex_activity", _activity)):
        sample = _sample(read, client, tid)
        if sample is not None:
            evidence[key] = sample
    work = _sample(_work, client, tid, evidence)
    if work is not None:
        evidence["artex_work"] = work
    return evidence
