"""Compare independent measurements to immutable, claim-specific requirements."""
from __future__ import annotations

import json

from live_contract import atomic_json, digest, mirror_json
from live_coverage import check_session_evidence
from live_investigation import deployment, pending, reviewed_plan, seed, validate

PREREQUISITES = {"access", "identity", "state", "prerequisite"}


def measurements(record, replay):
    entry = next((a for a in record["assignments"] if a["id"] == replay.get("assignment")), None)
    if not entry:
        raise ValueError("unassigned evidence")
    if replay["limitation"] or replay["exit_code"] or not replay["result"]["response_urls"]:
        return None, {}
    evidence = validate(json.loads(replay["result"]["observation"]), "observation")
    if not evidence["fresh_session"]:
        raise ValueError("independent replay must establish fresh starting conditions")
    allowed = {r["case"]: {q["id"] for q in r["requirements"]}
               for r in record["plan"]["investigations"] if r["case"] in entry["cases"]}
    checks = {}
    for item in evidence["checks"]:
        key = item["case"], item["requirement"]
        if key in checks or key[1] not in allowed.get(key[0], set()):
            raise ValueError("duplicate or unassigned replay measurement")
        checks[key] = item
    return evidence, checks


def review_attempt(record, investigation, replay, outcome):
    key, rid = investigation["case"], replay["id"]
    evidence, checks = measurements(record, replay)
    if not evidence:
        if outcome != "unresolved":
            raise ValueError("no independent measurements")
        return []
    if not any(k == key for k, _ in checks):
        raise ValueError("a replay must measure its assigned case")
    decisive = outcome != "unresolved"
    requirements = investigation["requirements"]
    matches, differences, rows = set(), set(), []
    environment = investigation["environment"]
    if decisive:
        if evidence["method"] != environment:
            raise ValueError("replay environment differs from the original claim")
        check_session_evidence(replay, environment, outcome == "reproduced")
    for req in requirements:
        reference = req["id"]
        fact = checks.get((key, reference))
        if not fact:
            continue
        observed = fact["value"]
        match = observed == req["expected"]
        (matches if match else differences).add(reference)
        status = "proven" if match else "inconclusive"
        if not match and outcome == "contradicted":
            status = "contradicted"
        if environment != evidence["method"] and req["property"] not in PREREQUISITES:
            status = "inconclusive"
        rows.append({"case": key, "investigation": investigation["id"], "requirement": reference,
                     "status": status, "evidence": [rid], "reason": fact["evidence"]})
    if outcome == "reproduced" and len(matches) != len(requirements):
        raise ValueError("partial proof cannot establish the full claim")
    if outcome == "contradicted":
        required = {r["id"] for r in requirements if r["property"] in PREREQUISITES}
        decisions = {r["id"] for r in requirements if r["property"] in {"boundary", "transition", "capability", "consequence"}}
        if (not required <= matches or not differences.intersection(decisions)
                or evidence.get("effective_control") is not True):
            raise ValueError("contradiction needs matching prerequisites and an effective control")
    return rows


def update_coverage(data, state, receipt):
    """The mutable workspace is a view. Publication recomputes coverage from private receipts."""
    from live_assignments import directory, history
    from live_contract import checked_json
    record = history(data, state)
    path = directory(state, data["run"]) / "coverage.json"
    ledger = checked_json(path) if path.exists() else pending(record["plan"])
    by_req = {(r["case"], r["requirement"]): r for r in ledger}
    for inv in record["plan"]["investigations"]:
        try:
            rows = review_attempt(record, inv, receipt, "unresolved")
        except (ValueError, KeyError, TypeError):
            continue  # An invalid or foreign attempt cannot earn coverage.
        for row in rows:
            by_req[row["case"], row["requirement"]].update(row)
    atomic_json(path, ledger)
    mirror_json(data, "verification-coverage.json", ledger)


def reconcile(data, results, bundle):
    record = bundle.get("history")
    if not record:
        if any(row["outcome"] != "unresolved" or row.get("replays") for row in results):
            raise ValueError("new live decisions require an owned investigation and replay")
        # No successful start. Keep a complete, explicitly uncredited inventory.
        plan = {"run": data["run"], "deployment": deployment(data), "investigations": [seed(data, c) for c in data["cases"]]}
        record = {"plan": plan, "assignments": [], "input_sha256": digest(data)}
        bundle["history"] = record
    elif (record["input_sha256"] != digest(data) or reviewed_plan(data) != record["plan"]):
        raise ValueError("investigation history differs from the selected input")
    by_case = {k: row for row in results for k in row["cases"]}
    assigned = {k: row["replays"] for row in bundle["case_replays"] for k in row["cases"]}
    coverage, proofs = [], []
    for inv in record["plan"]["investigations"]:
        key = inv["case"]
        result = by_case[key]
        outcome = result["outcome"]
        ledger = {r["requirement"]: r for r in pending({"investigations": [inv]})}
        for item in ledger.values():
            item.update(status=result.get("disposition", "untested"), reason=result["observation"])
        ids = assigned[key]
        if outcome != "unresolved" and not ids:
            raise ValueError("the case has no independent replay")
        if outcome == "reproduced":
            assessment = result.get("assessment")
            if not assessment or assessment["replay"] not in ids:
                raise ValueError("reproduction requires an independent impact assessment")
            decisive = bundle["replays"][assessment["replay"]]
            measured, _ = measurements(record, decisive)
            if measured.get("impact") != assessment["effect"]:
                raise ValueError("assessed consequence differs from the measured impact")
            if any(r["property"] == "transition" for r in inv["requirements"]) and not measured["state_changes"]:
                raise ValueError("chain proof requires the actual state changes")
        for rid in ids:
            replay = bundle["replays"][rid]
            if key not in next((a["cases"] for a in record["assignments"] if a["id"] == replay.get("assignment")), []):
                raise ValueError("foreign replay assignment")
            rows = review_attempt(record, inv, replay, outcome)
            for item in rows:
                current = ledger[item["requirement"]]
                if current["status"] == "proven" and item["status"] == "inconclusive":
                    continue
                item["evidence"] = list(dict.fromkeys(current["evidence"] + [rid]))
                current.update(item)
        if inv["environment"] == "browser" and outcome != "unresolved":
            result["method"] = "browser"
        coverage.extend(validate(r, "ledger") for r in ledger.values())
        proofs.append({"case": key, "investigation": inv["id"], "outcome": outcome, "replays": ids,
                       "rationale": result["observation"], "assessment": result.get("assessment"),
                       "missing": [r["requirement"] for r in ledger.values() if r["status"] != "proven"]})
    bundle.update(verification_coverage=coverage, proofs=proofs)


def stage(staged, data, bundle):
    record = bundle["history"]
    atomic_json(staged / "investigation-plan.json", record["plan"])
    atomic_json(staged / "verification-coverage.json", bundle["verification_coverage"])
    atomic_json(staged / "proof-assessments.json", bundle["proofs"])
    atomic_json(staged / "assignments.json", record["assignments"])
    atomic_json(staged / "gap-exploration.json", bundle["gaps"])
    for inv in record["plan"]["investigations"]:
        dest = staged / "investigations" / inv["id"]
        for item in record["assignments"]:
            if inv["case"] in item["cases"]:
                runs = [r for r in bundle["receipts"] if r["run"] == item["id"]]
                atomic_json(dest / "assignments" / (item["id"] + ".json"),
                            {"assignment": item, "native_tasks": [{"engine": r["engine"], "task": r["task_id"],
                              "status": r["status"], "receipt_sha256": digest(r)} for r in runs]})
        proof = next(p for p in bundle["proofs"] if p["case"] == inv["case"])
        atomic_json(dest / "decision.json", proof)
    return ["", "## Investigations", "",
            "[Plan](investigation-plan.json) · [Assignments](assignments.json) · [Gaps](gap-exploration.json) · "
            "[Coverage](verification-coverage.json) · [Proof assessments](proof-assessments.json)"]
