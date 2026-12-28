"""Admit an explicit follow-up against verified history, with no change to execution authority."""
from __future__ import annotations

from pathlib import Path

from live_assignments import aggregate, bind, save, task_input
from live_contract import checked_json, digest, safe_text, selected_engines
from live_investigation import facts, validate


def authorize(data, record, bundle, request):
    validate(request, "continuation")
    previous = record["assignments"][-1]
    if request["parent"] != previous["id"] or not request["gaps"]:
        raise ValueError("continuation needs the current predecessor and a material question")
    restored = record.get("restored", [])
    if any(r["cleanup"] != "complete" and digest(r) not in restored for r in bundle["receipts"]):
        raise ValueError("restore containment before continuing")
    investigations = {inv["case"]: inv for inv in record["plan"]["investigations"]}
    owners = {a["id"]: a for a in record["assignments"]}
    cases = []
    for gap in request["gaps"]:
        key = gap["case"]
        inv = investigations.get(key)
        if not inv or gap["requirement"] not in {r["id"] for r in inv["requirements"]}:
            raise ValueError("continue a requirement from the original investigation only")
        if key not in cases:
            cases.append(key)
        facts(data, key, gap["facts"])
        for ref in gap["evidence"]:
            owner = bundle["owners"].get(ref)
            if ref in bundle["replays"]:
                replay = bundle["replays"][ref]
                owner = owners[replay["assignment"]]
                if not replay["limitation"] and replay["exit_code"] == 0:
                    from live_proof import measurements
                    _, checks = measurements(record, replay)
                    if checks and not any(k == key for k, _ in checks):
                        raise ValueError("foreign replay reference")
            if not owner or key not in owner["cases"]:
                raise ValueError("unknown or foreign follow-up evidence")
        # A reviewed unmet requirement is sufficient when a native engine supplied no observation.
        if any(gap in a.get("gaps", []) for a in record["assignments"]):
            raise ValueError("follow-up repeats a completed question without new evidence or rationale")
    native_id = data["run"].split("-")[0] + "-" + digest([data["run"], request])[:12]
    if native_id in owners:
        raise ValueError("assignment identity collision")
    return {"id": native_id, "parent": previous["id"], "engine": data["engine"], "cases": cases,
            "gaps": request["gaps"], "request_sha256": digest(request), "plan_sha256": digest(record["plan"])}


def dispatch(data, host, *, follow=False, cancelled=lambda: False, execute_task=None):
    """Call under supervisor ownership. A repeat is a read of the original immutable receipts."""
    from live_bundle import load_records
    from live_supervisor import execute, publish_engine_records
    from live_cleanup import pending
    if pending(host.state):
        raise RuntimeError("restore containment before an assignment")
    if cancelled():
        raise InterruptedError("cancelled before assignment")
    record = bind(data, host.state)
    entry = record["assignments"][-1]
    if follow:
        request = checked_json(Path(data["workspace"]) / "continuation.json")
        matches = [a for a in record["assignments"] if a.get("request_sha256") == digest(request)]
        if matches:
            entry = matches[0]
        else:
            if cancelled():
                raise InterruptedError("cancelled before continuation")
            bundle = load_records(data, host.state)
            failed = [digest(r) for r in bundle["receipts"] if r["cleanup"] == "failed"]
            if failed and not set(failed) <= set(record.get("restored", [])):
                # Under the exclusive lease, require a clean host before permitting new work.
                from live_supervisor import recover_orphans
                try:
                    recover_orphans(host)
                except RuntimeError as exc:
                    raise ValueError("restore containment before continuing") from exc
                record["restored"] = failed
            if cancelled():
                raise InterruptedError("cancelled before continuation")
            entry = authorize(data, record, bundle, request)
            record["assignments"].append(entry)
            save(data, host.state, record)
    if entry["engine"] != "direct":
        task = task_input(data, record, entry)
        from live_supervisor import private_records
        rows, _ = private_records(task, host.state, complete=False)
        if not rows:
            if cancelled():
                raise InterruptedError("cancelled before execution")
            try:
                (execute_task or execute)(task, host, cancelled=cancelled)
            except (OSError, RuntimeError, ValueError) as exc:
                # A failed gateway preflight must not strand the run or invent native execution.
                if private_records(task, host.state, complete=False)[0]:
                    raise
                from live_supervisor import new_receipt, save_record
                for engine in selected_engines(task["engine"]):
                    receipt = new_receipt(task, engine, host.pins, host.values.get("LIVE_LLM_MODEL", ""),
                                          not_started="Preflight failed. " + safe_text(str(exc), 400))
                    save_record(host.state / "runs" / entry["id"] / engine, receipt, [])
        else:
            # Partial jobs can be reconciled by recovery alone.
            private_records(task, host.state)
    receipts, observations, _ = aggregate(data, host.state, record)
    publish_engine_records(data, receipts, observations)
    return {"run": data["run"], "assignment": entry["id"], "cases": entry["cases"],
            "engines": [{"engine": r["engine"], "status": r["status"], "observations": r["observation_count"]}
                        for r in receipts if r["run"] == entry["id"]],
            "observations": str(Path(data["workspace"]) / "observations.json")}


def close_gaps(data, results, bundle):
    path = Path(data["workspace"]) / "exclusions.json"
    exclusions = checked_json(path) if path.exists() else []
    if not isinstance(exclusions, list):
        raise ValueError("expected an array of exclusion reviews")
    by_case = {}
    for item in exclusions:
        validate(item, "exclusion")
        if item["case"] in by_case or not item["alternatives"]:
            raise ValueError("review authorized alternatives before safety exclusion")
        by_case[item["case"]] = item
    decisions = []
    for result in results:
        for case in result["cases"]:
            exclusion = None
            if result.get("disposition") == "safety_excluded":
                exclusion = by_case.pop(case, None)
                if not exclusion:
                    raise ValueError("safety exclusion requires a restriction, missing proof and alternative review")
                for alt in exclusion["alternatives"]:
                    if alt["decision"] == "viable":
                        raise ValueError("pursue the viable authorized alternative before closing")
                    if not set(alt["replays"]) <= set(result.get("replays", [])):
                        raise ValueError("alternative cites an unrelated replay")
                    if alt["decision"] == "attempted" and not alt["replays"]:
                        raise ValueError("attempted alternative needs an independent receipt")
            decisions.append({"case": case, "decision": result.get("disposition", result["outcome"]),
                              "reason": result["observation"], "next_step": result.get("next_step"),
                              "restriction_review": exclusion})
    if by_case:
        raise ValueError("exclusion review for an unknown or unrestricted case")
    bundle["gaps"] = {"continuations": [a for a in bundle["history"]["assignments"] if a["parent"]],
                      "decisions": decisions}
