"""Attributable measurements. Unknown costs and target effects stay unknown."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import math
from pathlib import Path
import resource
import sys
import time

from live_contract import checked_json, digest
from live_investigation import validate
from live_proof import measurements


def counters():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.process_time() + usage.ru_utime + usage.ru_stime, usage.ru_maxrss


def supervisor_cost(before):
    cpu, rss = counters()
    scale = 1 if sys.platform == "darwin" else 1024
    return {"cpu_seconds": round(max(0., cpu - before[0]), 6),
            "child_high_water_bytes": int(rss * scale) if rss > before[1] else None}


def contains(value, fact):
    if isinstance(value, dict):
        return any(contains(v, fact) for v in value.values())
    if isinstance(value, list):
        return any(contains(v, fact) for v in value)
    return isinstance(value, str) and fact in value


def contributions(data, bundle):
    path = Path(data["workspace"]) / "contributions.json"
    values = checked_json(path) if path.exists() else []
    if not isinstance(values, list):
        raise ValueError("expected an array of contributions")
    accepted, seen = [], set()
    reviews = {r["observation_id"]: r for r in bundle["reviews"]}
    observations = {r["id"]: r for r in bundle["observations"]}
    for row in values:
        validate(row, "contribution")
        oid, key, rid, fact = row["observation_id"], row["case"], row["replay"], row["fact"]
        review = reviews.get(oid, {})
        original = (review.get("outcome") == "reproduced" and key in review["cases"] and rid in review["replays"])
        related = any(d["outcome"] == "reproduced" and rid in d["replays"] and oid in d["observations"]
                      and any(o["case"] == key for o in d["origins"]) for d in bundle.get("related", []))
        if not (original or related) or (oid, key, rid, row["requirement"]) in seen:
            raise ValueError("invalid or duplicate contribution")
        seen.add((oid, key, rid, row["requirement"]))
        replay = bundle["replays"][rid]
        owner = bundle["owners"][oid]
        obs = observations[oid]
        receipt = next(r for r in bundle["receipts"] if r["run"] == owner["id"] and r["engine"] == obs["engine"])
        _, checks = measurements(bundle["history"], replay)
        check = checks.get((key, row["requirement"]))
        if bundle["history"]["plan"].get("version") == 2:
            if not any(r["case"] == key and r["requirement"] == row["requirement"] and
                       rid in r["evidence"] and r["status"] == "proven" for r in bundle.get("verification_coverage", [])):
                raise ValueError("engine attribution requires independently proven coverage")
        if (not check or fact not in check["evidence"]
                or not any(contains(obs[k], fact) for k in ("claim", "urls", "engine_observation", "reproduction"))
                or datetime.fromisoformat(receipt["finished_at"]) > datetime.fromisoformat(replay["started_at"])):
            raise ValueError("engine attribution requires a prior fact used in independent proof")
        accepted.append(dict(row, engine=obs["engine"], assignment=owner["id"], task=obs["task_id"]))
    return accepted


def telemetry(data):
    """External counters have a declared measurement source and a run identity."""
    path = Path(data["workspace"]) / "resource-metrics.json"
    fields = ("target_requests", "target_errors", "degraded_seconds", "cpu_seconds", "peak_memory_bytes",
              "storage_bytes", "verified_charge_usd", "interventions", "setup_seconds", "investigation_seconds",
              "review_seconds", "publication_seconds", "replay_seconds", "cleanup_seconds")
    measured = dict.fromkeys(fields)
    if path.exists():
        supplied = checked_json(path)
        if (not isinstance(supplied, dict) or supplied.get("run") != data["run"]
                or set(supplied) - {*fields, "run", "source"}
                or supplied.get("source") not in {"operator", "instrumentation", "billing"}):
            raise ValueError("invalid run measurement source")
        for field in fields:
            value = supplied.get(field)
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
                raise ValueError("invalid measured " + field)
            if field == "verified_charge_usd" and value is not None and supplied["source"] != "billing":
                raise ValueError("charges require a billing record")
        measured.update(supplied)
    return measured


def summarize(data, bundle, results):
    ledger, record = bundle["verification_coverage"], bundle["history"]
    seen = Counter(r["status"] for r in ledger)
    attempts = bundle["replays"]
    resumed = {a["id"]: a for a in record["assignments"] if a["parent"]}
    recovered = set()
    for row in ledger:
        if row["status"] not in ("proven", "contradicted"):
            continue
        for rid in row["evidence"]:
            assignment = resumed.get(attempts[rid]["assignment"], {})
            if any(g["case"] == row["case"] and g["requirement"] == row["requirement"]
                   for g in assignment.get("gaps", [])):
                recovered.add((row["case"], row["requirement"]))
    claims = {r["case"]: r for r in record["plan"]["investigations"]}
    effects = set()
    for result in results:
        if result["outcome"] == "reproduced":
            for key in result["cases"]:
                effect = [(r["property"], r["expected"]) for r in claims[key]["requirements"]
                          if r["property"] in ("access", "identity", "capability", "boundary", "consequence")]
                if record["plan"].get("version") == 2:
                    observed = bundle["replays"][result["assessment"]["replay"]]["witness"]
                    effect.extend((field, observed[field]) for field in ("actor", "authority", "impact"))
                effects.add(digest(effect))
    elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(data["prepared_at"])).total_seconds()
    return {"selected_cases": len(claims), "assignments": len(record["assignments"]),
            "requirements": dict(seen), "total_requirements": len(ledger),
            "covered_requirements": seen["proven"] + seen["contradicted"],
            "recovered_requirements": len(recovered), "verified_claim_effects": len(effects),
            "verified_related_effects": sum(r["outcome"] == "reproduced" for r in bundle["related"]),
            "attributed_contributions": contributions(data, bundle), "resources": telemetry(data),
            "elapsed_to_staging_seconds": round(max(0, elapsed), 3),
            "replay_attempts": len(attempts), "execution_failures": sum(bool(r["exit_code"] or r["limitation"]) for r in attempts.values()),
            "recovery_events": sum(any("Recovered" in text or "Rechecked" in text for text in r["limitations"])
                                   for r in bundle["receipts"]),
            "operator_value": "requires_matched_direct_comparison", "operator_value_blocks_release": False}
