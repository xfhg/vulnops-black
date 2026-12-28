"""Claim-derived investigation plans. Only the intake selects cases and authorizes endpoints."""
from __future__ import annotations

import json
from pathlib import Path
import re

from live_contract import atomic_json, checked_json, checked_publication, digest, sanitized

SCHEMA = "live-investigation.schema.json"
PLAN = "investigation-plan.json"
VERSION = 2
ORIGIN = "investigation-origin.json"
# These are observation requirements, not a mapping of finding classes to tools.
RENDERED = re.compile(r"\b(?:render(?:ed|ing)? (?:page|document|html)|browser[- ](?:execution|session|effect)|"
                      r"(?:javascript|script|code) execut(?:es?|ion|ed) (?:in|on|when)|"
                      r"(?:executes?|runs?) (?:arbitrary |attacker[- ]controlled )?(?:javascript|script)|"
                      r"cross[- ]site scripting|xss|dom (?:change|mutation)|in (?:the |a )?browser)\b", re.I)


def deployment(data):
    return digest([data["application"], data["endpoints"], data.get("scope")])


def seed(data, case):
    key = case["id"]
    actor = case.get("attacker") or {}
    claim = {k: case.get(k) for k in ("title", "attack_summary", "impact", "conditions", "missing_proof",
                                      "exploitation", "intended_behavior", "transitions")}
    rendered = bool(RENDERED.search(json.dumps(claim, ensure_ascii=False)))
    requirements = []

    def add(prop, expected, reason):
        index = len(requirements) + 1
        requirements.append({"id": f"R{index}", "property": prop, "expected": expected or "", "rationale": reason})

    add("access", actor.get("starting_access"), "Verify the initial access independently.")
    add("identity", None, "Identify the affected principal and its actual authority.")
    add("state", None, "Establish initial deployment state and account for changes from earlier tests.")
    for condition in case.get("conditions", []):
        add("prerequisite", condition if isinstance(condition, str) else "", "Verify the reviewed condition.")
    add("boundary", actor.get("boundary_crossed"), "Identify the actual security decision and compare a control.")
    for group in ("primitive_steps", "transitions"):
        for i, step in enumerate(case.get(group, [])):
            ref = f"{group}/{i}"
            add("transition", "", "Verify the state change in " + ref + " of the reviewed claim.")
    add("capability", None, "Measure the capability obtained under the stated authority.")
    add("consequence", None, "Observe the claimed effect and its impact limits.")
    row = {"id": "I-" + digest([data["run"], key])[:20], "case": key, "claim_sha256": digest(case),
            "dependencies": case.get("baseline_ids", []), "question": case.get("missing_proof") or case["title"],
            "environment": "browser" if rendered else "", "environment_reason": "",
            "requirements": requirements, "facts": []}
    if data.get("investigation_version") == VERSION:
        # A reviewer may split conditional requirements, never drop them.
        row.update(common=[r["id"] for r in requirements], paths=[])
    return row


def initialize(data):
    data["investigation_version"] = VERSION
    plan = {"version": VERSION, "run": data["run"], "deployment": deployment(data),
            "investigations": [seed(data, case) for case in data["cases"]]}
    atomic_json(Path(data["workspace"]) / PLAN, plan)
    if data.get("input"):
        atomic_json(Path(data["input"]).parent / ORIGIN, {"version": VERSION, "input_sha256": digest(data)})


def check_version(data, working):
    """Consult the preparation record outside the writable probe workspace."""
    version = data.get("investigation_version")
    marker = Path(working) / ORIGIN
    if version == VERSION or marker.exists() or marker.is_symlink():
        if type(version) is not int or version != VERSION or checked_json(marker) != {
                "version": VERSION, "input_sha256": digest(data)}:
            raise ValueError("investigation version or prepared input changed")
    elif "investigation_version" in data and (type(version) is not int or version != 1):
        raise ValueError("unknown investigation version")


def check_paths(data, row):
    if "common" not in row or "paths" not in row:
        raise ValueError("missing investigation paths")
    required = {r["id"]: r["property"] for r in row["requirements"]}
    common = set(row["common"])
    covered = common.copy()
    ids, citations = set(), set()
    for path in row["paths"]:
        branch = set(path["requires"])
        if path["id"] in ids or branch & common:
            raise ValueError("duplicate or overlapping proof path")
        ids.add(path["id"])
        covered.update(branch)
        refs = facts(data, row["case"], path["sources"])
        # The source supplies the alternative, never a helper or an engine.
        if not refs or not all(isinstance(s, str) and s.strip() for s in refs.values()):
            raise ValueError("path needs exact source statements")
        if len(row["paths"]) > 1:
            specific = frozenset(k for k in refs if k != "case/title")
            if not specific or specific in citations:
                raise ValueError("each alternative needs distinct source evidence")
            citations.add(specific)
        statements = [s.casefold() for ref, s in refs.items() if ref != "case/title"]
        for field in ("actor", "authority", "event"):
            phrase = re.escape(path[field].casefold())
            statements = [s for s in statements if re.search(r"(?<!\w)" + phrase + r"(?!\w)", s)]
            if not statements:
                raise ValueError("proof path lacks source evidence for " + field)
    if covered != set(required) or any(r not in common for r, prop in required.items()
                                       if prop not in {"prerequisite", "transition"}):
        raise ValueError("proof paths must account for every material requirement")


def validate(value, definition):
    checked_publication(value, SCHEMA, definition)
    if sanitized(value) != value:
        raise ValueError(f"{definition} contains unsanitized evidence")
    def check(v):
        if isinstance(v, str) and not v.strip():
            raise ValueError(f"blank field in {definition}")
        if isinstance(v, dict):
            for x in v.values():
                check(x)
        if isinstance(v, list):
            for x in v:
                check(x)
    check(value)
    return value


def facts(data, key, paths):
    """Only choose fields from the prepared case and its bound review, never a file or engine output."""
    case = next(c for c in data["cases"] if c["id"] == key)
    result = {}
    for path in paths:
        value = {"case": case, **data["reviewed_evidence"][key]}
        for part in path.split("/"):
            if isinstance(value, dict) and part in value:
                value = value[part]
            elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
                value = value[int(part)]
            else:
                raise ValueError("unavailable source fact for " + key)
        if value is None:
            raise ValueError("unavailable source fact for " + key)
        result[path] = value
    return result


def reviewed_plan(data):
    if data.get("input"):
        check_version(data, Path(data["input"]).parent)
    plan = validate(checked_json(Path(data["workspace"]) / PLAN), "plan")
    if plan.get("version", 1) != data.get("investigation_version", 1):
        raise ValueError("investigation plan version changed")
    if plan["run"] != data["run"] or plan["deployment"] != deployment(data):
        raise ValueError("investigation plan belongs to another run or deployment")
    cases = {c["id"]: c for c in data["cases"]}
    for row in plan["investigations"]:
        key = row["case"]
        if key not in cases:
            raise ValueError("duplicate or unselected investigation")
        base = seed(data, cases.pop(key))
        if any(row[k] != base[k] for k in ("id", "claim_sha256", "dependencies")):
            raise ValueError("investigation source changed")
        if base["environment"] == "browser" and row["environment"] != "browser":
            raise ValueError("the reviewed effect requires a browser")
        required = {r["id"]: r for r in base["requirements"]}
        seen = set()
        for req in row["requirements"]:
            rid = req["id"]
            original = required.pop(rid, None)
            if rid in seen or (original and (original["property"] != req["property"] or
                    original["expected"] and original["expected"] != req["expected"])):
                raise ValueError("duplicate or changed proof requirement")
            seen.add(rid)
        if required:
            raise ValueError("missing material requirement")
        if plan.get("version") == VERSION:
            check_paths(data, row)
        elif "common" in row or "paths" in row:
            raise ValueError("legacy plan cannot contain versioned proof paths")
        facts(data, key, row["facts"])
    if cases:
        raise ValueError("investigation plan omitted a selected case")
    return plan


def assignment_cases(data, plan, selected):
    rows = {r["case"]: r for r in plan["investigations"]}
    result = []
    for case in data["cases"]:
        key = case["id"]
        if key not in selected:
            continue
        row = rows[key]
        brief = {"question": row["question"], "environment": row["environment"],
                 "required": [[r["property"], r["expected"]] for r in row["requirements"]],
                 "facts": facts(data, key, row["facts"])}
        if row.get("paths"):
            brief.update(common=row["common"], paths=row["paths"])
        result.append(dict(case, investigation=brief))
    return result


def pending(plan):
    return [{"case": row["case"], "investigation": row["id"], "requirement": req["id"],
             "status": "untested", "evidence": [], "reason": req["rationale"]}
            for row in plan["investigations"] for req in row["requirements"]]
