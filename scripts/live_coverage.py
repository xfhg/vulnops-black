"""Keep guided discovery checks separate from the engine's blind findings."""
from __future__ import annotations

import json
from pathlib import Path
import re

from artifact_policy import publication_content_error
from live_contract import atomic_json, checked_json, digest, public_url, safe_text, url_allowed


DECISIONS = {"demonstrated": "reproduced", "tested_without_reproduction": "contradicted"}
REMAINDER = ("blocked", "excluded", "untested")
FIELDS = {"id", "source", "expected", "url", "method"}


def _inventory(data):
    path = Path(data["workspace"]) / "coverage.json"
    rows = checked_json(path) if path.exists() or path.is_symlink() else []
    if not isinstance(rows, list) or publication_content_error(rows):
        raise ValueError("coverage.json must contain a sanitized scenario array")
    seen = set()
    for row in rows:
        if (not isinstance(row, dict) or not FIELDS <= row.keys()
                or row.keys() - FIELDS - {"status", "reason", "finding", "replay"}
                or not all(isinstance(s, str) and s.strip() and safe_text(s) == s for s in row.values())):
            raise ValueError("invalid or sensitive coverage scenario")
        if row["method"] not in ("http", "browser") or public_url(row["url"]) != row["url"]:
            raise ValueError("coverage needs a method and a public response URL")
        if row["id"] in seen or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", row["id"]):
            raise ValueError("duplicate or invalid coverage scenario ID")
        seen.add(row["id"])
        if row.get("status") != "excluded" and not url_allowed(data["scope"], row["url"]):
            raise ValueError("out-of-scope scenarios must be excluded")
    return rows


def _snapshot(data, results, rows):
    return {"input": digest(data), "blind": digest(results),
            "inventory": digest({r["id"]: {k: r.get(k) for k in FIELDS | {"finding"}} for r in rows})}


def _checkpoint(data, state):
    return Path(state) / "runs" / data["run"] / "blind-coverage.json"


def begin_guided(data, state, name):
    """Run under supervisor ownership, before executing the first guided replay."""
    helper = Path(name)
    if helper.parts[:2] != ("helpers", "guided"):
        return
    if data["mode"] != "discover":
        raise ValueError("guided checks require live discovery")
    rows = _inventory(data)
    if not any(helper == Path("helpers/guided") / (r["id"] + ".py")
               and r.get("status") != "excluded" and not r.get("finding") for r in rows):
        raise ValueError("guided helper must match an eligible scenario ID")
    results = checked_json(Path(data["workspace"]) / "results.json")
    if not isinstance(results, list):
        raise ValueError("expected blind discovery results before guided checks")
    from live_bundle import discovery_reviews, load_records
    checkpoint = _checkpoint(data, state)
    snapshot = _snapshot(data, results, rows)
    if not checkpoint.exists():
        discovery_reviews(data, results, load_records(data, state))
        if snapshot["blind"] != digest(results):
            raise ValueError("use unique public response URLs before freezing blind results")
        atomic_json(checkpoint, snapshot)
    elif checked_json(checkpoint) != snapshot:
        raise ValueError("blind results and scenario inventory are frozen")


def _session_evidence(row, replay):
    if "finding" not in row and replay["script"] != "helpers/guided/" + row["id"] + ".py":
        raise ValueError("guided receipt belongs to a different scenario")
    check_session_evidence(replay, row["method"], row["status"] == "demonstrated")


def check_session_evidence(replay, method, demonstrated):
    evidence = json.loads(replay["result"]["observation"])
    if (not isinstance(evidence, dict) or evidence.get("fresh_session") is not True
            or evidence.get("method") != method
            or not all(isinstance(evidence.get(k), str) and evidence[k].strip() for k in ("control", "observed"))):
        raise ValueError("replay evidence needs fresh session, method, control and observation")
    if method == "browser" and evidence.get("browser_marker") is not demonstrated:
        raise ValueError("browser evidence requires a measured marker result")


def coverage_ledger(data, results, bundle, state=None):
    """Called after discovery_reviews. Only supervisor-held receipts can prove a result."""
    from live_bundle import check_replays, discovery_event
    rows = _inventory(data)
    snapshot = _snapshot(data, results, rows)
    checkpoint = _checkpoint(data, state) if state is not None else None
    frozen = checkpoint is not None and checkpoint.exists()
    if frozen and checked_json(checkpoint) != snapshot:
        raise ValueError("blind results and scenario inventory are frozen")
    attempts = {}
    for rid, replay in bundle["replays"].items():
        if replay["script"].startswith("helpers/guided/"):
            if not frozen:
                raise ValueError("guided checks require a frozen blind pass")
            attempts.setdefault(Path(replay["script"]).stem, []).append(rid)
    if any(name.startswith("helpers/guided/") for finding in results for name in finding["scripts"]):
        raise ValueError("guided evidence cannot receive blind finding credit")
    findings = {r["id"]: r for r in results}
    used = set()
    counts = dict.fromkeys((*DECISIONS, *REMAINDER), 0)
    scores = {"blind": 0, "guided": 0}
    for row in rows:
        status = row.get("status", "untested")
        if status not in counts:
            raise ValueError("unknown scenario status")
        counts[status] += 1
        row["status"] = status
        row["attempts"] = attempts.pop(row["id"], [])
        if row["attempts"] and (status in ("untested", "excluded") or "finding" in row):
            raise ValueError("guided attempts must be accounted for")
        if status in REMAINDER:
            if "replay" in row or "finding" in row or (status != "untested" and "reason" not in row):
                raise ValueError("unverified scenarios cannot claim evidence and need a reason when blocked or excluded")
            continue
        rid = row.get("replay")
        replay = bundle["replays"].get(rid)
        if (not replay or rid in used or not re.fullmatch(r"RP-[0-9a-f]{16}", rid)
                or replay["id"] != rid or replay["input_sha256"] != snapshot["input"]):
            raise ValueError("coverage decision requires a distinct successful matching replay")
        check_replays(data, bundle, [rid], DECISIONS[status], [replay["script"]], [row["url"]])
        used.add(rid)
        if "finding" in row:
            finding = findings.get(row["finding"])
            if (not finding or finding["outcome"] != DECISIONS[status]
                    or rid not in finding["replays"] or row["url"] not in finding["response_urls"]):
                raise ValueError("scenario differs from its blind finding")
            event = replay["witness"]
            if (event["cases"] != [row["finding"]] or event["method"] != row["method"]
                    or event.get("outcome") != DECISIONS[status] or event["url"] != row["url"]
                    or event.get("scenario") != {"id": row["id"], "expected": row["expected"]}):
                raise ValueError("scenario differs from its measured finding")
            row["pass"] = "blind"
        else:
            if not frozen:
                raise ValueError("guided checks require a frozen blind pass")
            discovery_event(data, row, replay, guided=True)
            row["pass"] = "guided"
        if row["pass"] == "guided" or row["method"] == "browser":
            _session_evidence(row, replay)
        if status == "demonstrated":
            scores[row["pass"]] += 1
    if attempts:
        raise ValueError("unregistered guided replay")
    tested = sum(counts[status] for status in DECISIONS)
    return {"run": data["run"], "scope_sha256": data["scope"]["sha256"], "blind_sha256": snapshot["blind"],
            "inventory_sha256": snapshot["inventory"], "counts": counts, "demonstrated": scores, "scenarios": rows,
            "incomplete": not tested or bool(counts["untested"] or counts["blocked"])}


def coverage_summary(ledger):
    title = "## [Scenario coverage](coverage.json)"
    if not ledger["scenarios"]:
        return title + "\n\nCoverage incomplete. The scenario inventory is unknown."
    if ledger["incomplete"]:
        title += " — incomplete"
    scores = ledger["demonstrated"]
    return (title + f"\n\n{len(ledger['scenarios'])} inventoried scenarios. "
            f"{scores['blind']} demonstrated during blind discovery and {scores['guided']} during guided checks. "
            + ", ".join(f"{ledger['counts'][key]} {key.replace('_', ' ')}"
                        for key in ("tested_without_reproduction", *REMAINDER)) + ".")
