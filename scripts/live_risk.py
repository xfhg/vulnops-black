"""Report replay-backed impact separately from engine observations and diagnostics."""
from collections import Counter, defaultdict

from live_contract import checked_publication


OPEN_DISPOSITIONS = ("inconclusive", "environment_blocked", "safety_excluded", "not_applicable", "untested", "execution_failed")
REPLAY_LABELS = {
    "pending": "Awaiting independent replay",
    "not_performed": "Not performed",
    "unavailable": "Independent verification unavailable",
    "reproduced": "Independently reproduced",
    "contradicted": "Independently contradicted",
    "inconclusive": "Inconclusive after replay",
}


def replay_status(result, receipts):
    """Keep the original case disposition separate from what was independently tested."""
    if receipts:
        return "inconclusive" if result["outcome"] == "unresolved" else result["outcome"]
    if "replay_status" in result:
        return result["replay_status"]
    disposition = result.get("disposition")
    if disposition in ("environment_blocked", "safety_excluded", "not_applicable"):
        return "unavailable"
    return "not_performed"


def check_disposition(row):
    if row.get("disposition") not in OPEN_DISPOSITIONS:
        raise ValueError("unresolved case needs a disposition from " + ", ".join(OPEN_DISPOSITIONS))
    if not isinstance(row.get("next_step"), str) or not row["next_step"].strip():
        raise ValueError("unresolved case needs a nonempty next_step")
    if row["disposition"] == "untested" and (row.get("response_urls") or row.get("replays")):
        raise ValueError("untested case cannot claim responses or replays")


def service_risk(severity, effect):
    """Organizational priority, never a replacement CVSS score."""
    if effect in {"takeover", "privileged_access"} and severity != "critical":
        return "high"
    return severity


def check_assessment(data, row, decisive, replays):
    if "assessment" not in row:
        if data.get("live_protocol") and row["outcome"] == "reproduced":
            raise ValueError("new reproduced findings need an impact assessment")
        return  # Historical results have no structured impact review.
    review = checked_publication(row["assessment"], "live-engine.schema.json", "assessment")
    if row["outcome"] != "reproduced" or review["replay"] not in decisive:
        raise ValueError("assessment requires its own successful independent replay")
    if not set(row["response_urls"]).intersection(replays[review["replay"]]["result"]["response_urls"]):
        raise ValueError("assessment replay did not reach a claimed response")
    if not review["reason"].strip():
        raise ValueError("assessment requires a reason")
    if not review["chain"] and any(c.get("finding_kind") == "chain" and c["id"] in row.get("cases", [])
                                   for c in data.get("cases", [])):
        raise ValueError("a chain assessment needs an end-to-end replay")


def reporting(data, bundle, results):
    """Call after verification or discovery has validated the result and receipt links."""
    sources = {c["id"]: c for c in data.get("cases", [])}
    observations = {o["id"]: o for o in bundle["observations"]}
    linked = defaultdict(list)
    for review in bundle["reviews"]:
        obs = observations[review["observation_id"]]
        for key in review["cases"]:
            linked[key].append({k: obs[k] for k in ("id", "severity", "cvss", "engine_confirmed") if k in obs})
    # Verification can resolve older inputs to a unique receipt during review.
    assigned = {key: item["replays"] for item in bundle.get("case_replays", []) for key in item["cases"]}
    rows = []
    for result in results:
        for key in result["cases"] if "cases" in result else [result["id"]]:
            source = sources.get(key, {})
            assessment = result.get("assessment")
            risk = service_risk(assessment["severity"], assessment["effect"]) if assessment else None
            row = {"id": key, "outcome": result["outcome"], "source_severity": source.get("severity"), "source_cvss": source.get("cvss"),
                   "replay_status": replay_status(result, assigned.get(key, result.get("replays"))),
                   "native": linked[key], "service_risk": risk, "assessment": assessment,
                   "chain": source.get("finding_kind") == "chain" or bool(assessment and assessment["chain"]),
                   "baseline_ids": source.get("baseline_ids", [])}
            if result.get("method") == "browser":
                row["method"] = "browser"
            if data["mode"] == "verify":
                row.update(disposition=result.get("disposition", result["outcome"]),
                           reason=result.get("observation"), next_step=result.get("next_step"))
            rows.append(row)
    outcomes = Counter(row["outcome"] for row in rows)
    unit = "audit cases" if data["mode"] == "verify" else "blind findings"
    counts = {name: outcomes[name] for name in ("reproduced", "contradicted", "unresolved")}
    replay_counts = Counter(row["replay_status"] for row in rows)
    if not any(replay_counts[s] for s in ("reproduced", "contradicted", "inconclusive")):
        counts["reproduced"] = counts["contradicted"] = None
    engines = {}
    for receipt in bundle["receipts"]:
        row = engines.setdefault(receipt["engine"], {"records": 0, "diagnostics": None, "tasks": []})
        row["records"] += receipt["observation_count"]
        if receipt.get("native_coverage"):
            row["diagnostics"] = dict(Counter(row["diagnostics"] or {}) + Counter(receipt["native_coverage"]))
            for name in receipt["native_coverage"]:
                row["diagnostics"].setdefault(name, 0)
        row["tasks"].append({"run": receipt.get("run"), "task": receipt.get("task_id"),
                             "status": receipt.get("status"), "gaps": receipt.get("native_diagnostics", [])})
    review = {"outcome_counts": {"unit": unit, "total": len(rows), **counts},
              "replay_counts": dict(replay_counts), "native_coverage": engines, "risk_assessments": rows}
    if data["mode"] == "verify":
        review["disposition_counts"] = dict(Counter(row["disposition"] for row in rows))
    return review


def report_lines(review, prose):
    counts = review["outcome_counts"]
    lines = ["", "## Coverage and critical-service risk", ""]
    if counts["reproduced"] is None:
        state = "Pending" if review["replay_counts"].get("pending") else "Not performed"
        lines.append("{total} {unit}. {unresolved} unresolved.".format(**counts) + f" Independent replay — {state}.")
    else:
        lines.append("{total} {unit}. {reproduced} reproduced, {contradicted} contradicted, {unresolved} unresolved.".format(**counts))
    outstanding = [f"{label} · {review['replay_counts'][status]}" for status, label in REPLAY_LABELS.items()
                   if status in review["replay_counts"] and status not in ("reproduced", "contradicted")]
    if outstanding:
        lines.extend(["", *("- " + item for item in outstanding), ""])
    if "disposition_counts" in review and counts["unresolved"]:
        totals = review["disposition_counts"]
        details = [f"{totals[d]} {d.replace('_', ' ')}" for d in OPEN_DISPOSITIONS if totals.get(d)]
        if totals.get("unresolved"):
            details.append(f"{totals['unresolved']} without a recorded disposition (legacy)")
        lines.append("Unresolved case dispositions include " + ", ".join(details) + ".")
    for engine, row in review["native_coverage"].items():
        lines.append(f"- {engine} supplied {row['records']} native records.")
        d = row["diagnostics"]
        if d is not None:
            lines.append("  Native diagnostics count {needs_follow_up} follow-up entries, "
                         "{agent_recorded_no_coverage} agents without coverage entries, "
                         "{unrecorded_risk_class} unmatched risk labels and {other} other entries. "
                         "These counts are separate from case outcomes.".format(**d))
    lines += ["", "Unauthorized privileged access and takeover carry at least High priority. "
              "A chain requires evidence of the final effect. Native ratings and source severity remain separate.", "",
              "| ID | Disposition | Source severity | Engine record and severity | Independent verification | VulnOps risk | Evidence and rationale |",
              "|---|---|---|---|---|---|---|"]
    for row in review["risk_assessments"]:
        label = prose(row["id"]) + (" (chain)" if row["chain"] else "")
        if row["baseline_ids"]:
            label += " via " + ", ".join(map(prose, row["baseline_ids"]))
        native = ", ".join(("Engine-confirmed " if o.get("engine_confirmed") else "Engine claim ") +
                           prose(o["id"]) + " " + o["severity"] +
                           (f" {o['cvss']:.1f}" if "cvss" in o else "") for o in row["native"])
        status = row.get("disposition", row["outcome"]).replace("_", " ")
        risk = row["service_risk"] or ("Review required" if status == "reproduced" else "—")
        a = row["assessment"]
        evidence = (f"[{a['replay']}](replays/{a['replay']}.json) · {a['effect'].replace('_', ' ')} · "
                    + prose(a["reason"])) if a else "—"
        if row.get("next_step"):
            evidence = prose(row["reason"]) + " **Next step** " + prose(row["next_step"])
        source = prose(row["source_severity"]) if row["source_severity"] else "Unreported"
        replay = REPLAY_LABELS[row["replay_status"]]
        if row.get("method") == "browser":
            replay += " (browser)"
        lines.append(f"| {label} | {status} | {source} | {native or '—'} | {replay} | {risk} | {evidence} |")
    return lines
