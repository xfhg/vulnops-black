"""Read-only ARTEX 0.7.1 diagnostics. No native record establishes independent proof."""
from collections import Counter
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
        marker = re.match(r"\[blocked-prerequisite:(account|role|approval|other)\]", payload["summary"])
        facts.append({"fact_id": identifier(row["id"]), "category": marker[1] if marker else "unspecified"})
    return {"task_id": tid, "facts": facts}


def _activity(client, tid):
    # Without an intent filter ActivityList returns this task only. Retain
    # worker event windows, never summaries, tool inputs or model messages.
    cursor, windows = 0, {}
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
            cursor = item["seq"]
            if not re.fullmatch(r"work#[1-9][0-9]*", item["worker"]):
                continue
            key = item["worker"], identifier(item["intent_id"])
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
    return {"task_id": tid, "windows": list(windows.values()), "peak_overlapping_workers": peak}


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
    return evidence
