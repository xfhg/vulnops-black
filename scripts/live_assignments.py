"""Supervisor-owned execution history. The primary run stays stable across native tasks."""
from __future__ import annotations

from pathlib import Path

from advantage_contract import component
from live_contract import atomic_json, checked_json, digest, mirror_json
from live_investigation import assignment_cases, facts, pending, reviewed_plan


def directory(state, run):
    return Path(state) / "runs" / component(run)


def stopped(state, run):
    return (directory(state, run) / "cancelled.json").exists()


def stop(state, run):
    atomic_json(directory(state, run) / "cancelled.json", {"run": run, "cancelled": True})


def history(data, state):
    path = directory(state, data["run"]) / "assignments.json"
    if not path.exists():
        return None
    record = checked_json(path, limit=float("inf"))
    if record["input_sha256"] != digest(data):
        raise ValueError("the investigation input changed")
    return record


def save(data, state, record):
    atomic_json(directory(state, data["run"]) / "assignments.json", record)
    mirror_json(data, "assignments.json", record["assignments"])


def bind(data, state):
    """Freeze the operator-reviewed requirements once, before the first task or replay."""
    if Path(data["output"]).exists() or stopped(state, data["run"]):
        raise ValueError("live run is closed or cancelled")
    plan = reviewed_plan(data)
    record = history(data, state)
    if record:
        if record["plan"] != plan:
            raise ValueError("frozen investigation plan changed")
        return record
    initial = {"id": data["run"], "parent": None, "cases": [c["id"] for c in data["cases"]],
               "engine": data["engine"], "plan_sha256": digest(plan)}
    record = {"plan": plan, "input_sha256": digest(data), "assignments": [initial]}
    save(data, state, record)
    mirror_json(data, "verification-coverage.json", pending(plan))
    return record


def task_input(data, record, assignment):
    cases = assignment_cases(data, record["plan"], assignment["cases"])
    for case in cases:
        for gap in assignment.get("gaps", []):
            if gap["case"] == case["id"]:
                # Keep private reasoning, prior observations and executor identity off the wire.
                brief = case["investigation"]
                brief.setdefault("follow_up", []).append({"question": gap["question"], "requirement": gap["requirement"]})
                brief["facts"].update(facts(data, case["id"], gap["facts"]))
    return dict(data, cases=cases, run=assignment["id"], parent_run=data["run"], assignment=assignment)


def current(data, state):
    if data.get("investigation_version"):
        record = history(data, state)
        if record:
            return task_input(data, record, record["assignments"][-1])
    return data


def aggregate(data, state, record):
    from live_supervisor import private_records
    receipts, rows, owners = [], [], {}
    for entry in record["assignments"]:
        assigned = task_input(data, record, entry)
        runs, observations = private_records(assigned, state)
        for observation in observations:
            if observation["id"] in owners:
                raise ValueError("native task reused an earlier observation identity")
            owners[observation["id"]] = entry
        identities = {(r["engine"], r["task_id"]) for r in receipts if r["task_id"] is not None}
        if any((r["engine"], r["task_id"]) in identities for r in runs):
            raise ValueError("native task reused across assignments")
        receipts.extend(runs)
        rows.extend(observations)
    return receipts, rows, owners
