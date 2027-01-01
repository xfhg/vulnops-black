"""Report replay-backed impact separately from engine observations and diagnostics."""
from collections import Counter, defaultdict

from live_artex_evidence import SKILLS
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


def _bound_exchanges(receipt, bundle):
    """Count only distinct finding references. The 0.7.1 traffic list is global."""
    tid = receipt.get("task_id")
    rows = [o for o in bundle["observations"] if o.get("engine") == "artex" and o.get("task_id") == tid]
    owners = bundle.get("owners", {})
    if (not tid or len(rows) != receipt["observation_count"]
            or any("traffic_refs" not in o or (owners and owners.get(o["id"], {}).get("id") != receipt.get("run"))
                   for o in rows)):
        return None
    return len({ref["id"] for o in rows for ref in o["traffic_refs"]})


def replay_conflicts(replays):
    """Compare independent witnesses, including successful attempts omitted from a result.

    Session IDs and measured effects vary across attempts. Compare the recorded
    inputs instead. Never publish the comparison key or group across assignments.
    """
    groups = defaultdict(lambda: defaultdict(list))
    for rid, replay in replays.items():
        event = replay.get("witness")
        if (not event or not event.get("fresh_session") or replay.get("exit_code") != 0
                or replay.get("limitation") or replay.get("witness_error")
                or event.get("outcome") not in ("reproduced", "contradicted")):
            continue
        conditions = tuple(event.get(k) for k in ("run", "assignment", "url", "method", "actor", "authority",
                                                  "event", "state", "control"))
        key = (conditions, event["identity"]["url"], tuple(sorted(event["cases"])),
               tuple(sorted(event.get("observation_ids", []))), tuple(sorted(event.get("scenario", {}).items())))
        groups[key][event["outcome"]].append(rid)
    return sorted(sorted(group["reproduced"] + group["contradicted"]) for group in groups.values() if len(group) == 2)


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
        task = {"run": receipt.get("run"), "task": receipt.get("task_id"),
                "status": receipt.get("status"), "gaps": receipt.get("native_diagnostics", [])}
        diagnostics = receipt.get("native_coverage")
        if receipt["engine"] == "artex":
            task.update(profile=receipt.get("artex_profile"), roles=receipt.get("artex_roles"))
            task["mode"] = ("verification" if data["mode"] == "verify" else
                            "account_assisted_discovery" if task["roles"] else
                            "autonomous_discovery" if task["roles"] == [] else "discovery")
            task.update(bound_exchanges=_bound_exchanges(receipt, bundle), target_requests=None, state_conflicts=None)
            for name in ("skills", "activity", "ledger", "blockers", "work"):
                evidence = receipt.get("artex_" + name)
                task[name] = evidence if evidence and evidence["task_id"] == task["task"] else None
            if not task["ledger"] or diagnostics is None or "native_diagnostics" not in receipt:
                task["ledger"] = task["gaps"] = diagnostics = None
            task["diagnostics"] = diagnostics
        if diagnostics is not None:
            totals = Counter(row["diagnostics"] or {})
            totals.update(diagnostics)
            row["diagnostics"] = dict(totals)
        row["tasks"].append(task)
    artex = engines.get("artex")
    if artex and any(t["ledger"] is None for t in artex["tasks"]):
        artex["diagnostics"] = None  # Never report a partial total as complete.
    review = {"outcome_counts": {"unit": unit, "total": len(rows), **counts},
              "replay_counts": dict(replay_counts), "native_coverage": engines, "risk_assessments": rows}
    conflicts = replay_conflicts(bundle.get("replays", {}))
    if conflicts:
        review["replay_conflicts"] = conflicts
    if data["mode"] == "verify":
        review["disposition_counts"] = dict(Counter(row["disposition"] for row in rows))
    return review


def _work_lines(work):
    if work is None:
        return ["    - Planner capabilities, dependencies and repeated work unknown."]
    links, blocked = work["links"], work["blocked_work"]
    closed = sum(link["relation"] == "consumes" and link["status"] == "closed" for link in links)
    lines = ["    - Planner capabilities · {held} held, {required} required, {closed} closed. "
             "ARTEX verification flags · {verified}. Independent replay is separate.".format(**work["capabilities"]),
             "    - Planner intents · {planner}. Declared gains · {with_gains}. "
             "Declared dependencies · {with_consumes}. ".format(**work["intents"]) + f"{len(links)} explicit capability links, "
             f"{work['intents']['unresolved_references']} references without a matching capability in this task."]
    if closed:
        lines.append(f"    - Dependencies on capabilities marked closed · {closed}. Review these before retrying.")
    if blocked is None:
        lines.append("    - Repeated blocker reports and retries unknown.")
    else:
        overlap = blocked["overlapping_pairs"]
        lines.append("    - {repeated_facts} repeated blocker reports, {unclassified} unclassified. "
                     "{linked_retries} linked retries. Evidence text was unchanged for {same_evidence}, "
                     "changed for {changed_evidence} and unavailable for {unknown_evidence}.".format(**blocked))
        lines.append("    - Overlapping intent pairs with matching blockers · "
                     + ("unknown" if overlap is None else str(overlap)) + ". Target state conflicts unknown.")
    return lines


def _traffic_lookup_line(activity, *, other=False):
    actor = "Other native agents" if other else "Worker"
    label = f"    - {actor} `get_finding_traffic` results"
    counts = activity.get("other_traffic_lookups" if other else "traffic_lookups")
    if not counts:
        return label + " unknown."
    caveats = []
    if counts["missing_fields"]:
        caveats.append("missing activity fields")
    if counts["sequence_gap"]:
        caveats.append("gaps in activity IDs")
    def value(key):
        return "unknown" if counts[key] is None else str(counts[key])
    line = f"{label} · attempts {value('attempts')} · errors {value('errors')}"
    if not other:
        line += f" · longest consecutive errors for one worker and intent {value('longest_error_run')}"
    if not other and counts["longest_error_run"]:
        for window in activity["windows"]:
            if window.get("traffic_lookups", {}).get("longest_error_run") == counts["longest_error_run"]:
                line += f" (`{window['worker']}`, intent {window['intent_id']})"
                break
    if caveats:
        line += ". Counts are lower bounds due to " + " and ".join(caveats)
    return line + "."


def _artex_lines(task, prose):
    tid = task["task"] or "unassigned"
    lines = [f"  - ARTEX task {prose(tid)} · {prose(task['run'] or 'unknown run')} · "
             f"{task['mode'].replace('account_assisted', 'account-assisted').replace('_', ' ')} · "
             f"supervisor status {prose(task['status'] or 'unknown')}"]
    ledger, gaps = task["ledger"], task["gaps"]
    if ledger is None:
        lines.append("    - Native coverage and open items unknown. No matching ledger was available.")
    else:
        lines.append(f"    - Native run state `{ledger['state']}`. {len(ledger['entries'])} coverage entries. "
                     f"{len(gaps)} open items, including {task['diagnostics']['needs_follow_up']} follow-up entries.")
        for gap in gaps:
            label = gap.get("risk_area") or "class " + gap["risk_area_sha256"][:12]
            where = "surface " + gap["surface_sha256"][:12] if "surface_sha256" in gap else "all surfaces"
            lines.append(f"      - {prose(label)} · {where} · {prose(gap['kind'].replace('_', ' '))}")
    profile, roles = task["profile"], task["roles"]
    if profile:
        lines.append(f"    - Profile `{profile['profile']}` · worker prompt v{profile['worker_prompt_version']} · "
                     "visible skills " + ", ".join(profile["visible_skills"]) + ".")
        if "planner_guidance" in profile:
            lines.append(f"    - Planner guidance · {profile['planner_guidance']}.")
    if roles is not None:
        lines.append("    - Supplied roles " + (", ".join(roles) or "none") + ".")
    if task["blockers"] is None:
        lines.append("    - Worker-reported prerequisites unknown.")
    elif not task["blockers"]["facts"]:
        lines.append("    - No worker prerequisite blockers recorded.")
    else:
        for fact in task["blockers"]["facts"]:
            lines.append(f"    - Worker reported missing prerequisite · {fact['category']} · fact {fact['fact_id']}.")
    calls = []
    for name in SKILLS:
        usage = (task["skills"] or {}).get(name)
        count = "unknown"
        if usage:
            count = str(usage["worker"])
            if usage["window_full"]:
                count = ("at least " + count if usage["worker"] else "unknown") + " (limited history)"
        calls.append(name + " " + count)
    lines.append("    - Successful worker skill lookups · " + " · ".join(calls) + ".")
    if task["activity"]:
        activity = task["activity"]
        lines.append(f"    - {len(activity['windows'])} worker activity windows. "
                     f"Peak overlap of {activity['peak_overlapping_workers']} workers.")
        lines.append(_traffic_lookup_line(activity))
        lines.append(_traffic_lookup_line(activity, other=True))
    else:
        lines.append("    - Worker activity unknown.")
    lines.extend(_work_lines(task["work"]))
    bound = task["bound_exchanges"]
    lines.append("    - Distinct exchanges linked to findings · " + ("unknown" if bound is None else str(bound))
                 + ". Total target requests unknown from ARTEX.")
    return lines


def report_lines(review, prose):
    counts = review["outcome_counts"]
    lines = ["", "## Coverage and critical-service risk", ""]
    for group in review.get("replay_conflicts", []):
        lines.append("Conflicting independent outcomes under matching recorded conditions · " + ", ".join(group) + ".")
    scenarios = review.get("scenario_coverage")
    if scenarios and scenarios["declared"]:
        lines.append("{assessed} of {declared} declared scenarios assessed.".format(**scenarios))
        lines.append("Demonstrated scenarios · {blind} in blind discovery and {guided} in guided checks."
                     .format(**scenarios["demonstrated"]))
    if review.get("accepted_findings") is not None:
        lines.append(f"Independently reproduced effects · {review['accepted_findings']}. "
                     "Shared effects count once. Native gaps do not count as findings.")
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
        if engine == "artex":
            for task in row["tasks"]:
                lines.extend(_artex_lines(task, prose))
            continue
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
