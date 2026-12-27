"""Prepare immutable inputs for engine-backed live work."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
from urllib.parse import urlsplit
import re

from advantage_contract import component, inside
from live_contract import ROOT, digest, atomic_json, config, load_scope, sanitized, scope_endpoints, selected_engines
from dossier_contract import validate_publication_schema
from report_bundle import document


def assert_idle(root):
    session = os.environ.get("VULNOPS_LAUNCHER_SESSION_ID")
    pointer = Path(os.environ.get("VULNOPS_AUDIT_CONTEXT", root / ".harness/audit-context.json"))
    if session and pointer.is_file() and document(pointer.parent, pointer.name).get("launcher_session_id") == session:
        raise ValueError("finish or close this session's ordinary audit before live testing")


def target_config(root, *, require_source=True, blind=False):
    target = (root / "target").resolve(strict=require_source)
    value = document(root, "context/target.json")
    validate_publication_schema(value, "live-target.schema.json")
    for i, endpoint in enumerate(value["endpoints"]):
        parts = urlsplit(endpoint["url"])
        if (not parts.scheme or parts.scheme == "file" or not parts.hostname or parts.port == 0
                or parts.username is not None or re.search(r"[\s\\\x00-\x1f\x7f]", endpoint["url"])):
            raise ValueError(f"context/target.json endpoints[{i}].url must be a network URL without credentials")
        if blind:
            # Retain operator authorization, but never resolve or send a repository path.
            endpoint.pop("repo", None)
            endpoint.setdefault("service", f"service-{i+1}")
        elif "repo" in endpoint:
            repo = Path(endpoint["repo"])
            location = (target / repo).resolve()
            if repo.is_absolute() or ".." in repo.parts or not location.is_relative_to(target) or not location.is_dir():
                raise ValueError(f"context/target.json endpoints[{i}].repo must be an existing directory within target/")
    return value


def declared_endpoints(root, *, require_source=True):
    return target_config(root, require_source=require_source)["endpoints"]


def inventory(root, *, optional=False):
    args = [sys.executable, str(ROOT / "scripts/target-inventory.py"), str(root / "target")]
    if os.environ.get("VULNOPS_APPLICATION_NAME"):
        args += ["--application-name", os.environ["VULNOPS_APPLICATION_NAME"]]
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode:
        if optional:
            return None
        raise ValueError(result.stderr.strip() or "target inventory failed")
    return json.loads(result.stdout)


def report_case(item, finding, run_id, status):
    """Project reviewed facts, without copying generated examples, secrets or runner state."""
    fields = ("finding_kind", "category", "risk_score", "confidence", "attacker", "intended_behavior",
              "attack_summary", "affected_components", "root_cause", "root_cause_location", "root_causes",
              "trace", "conditions", "exploitation", "primitive_steps", "transitions", "impact", "impact_limits",
              "objective_ids", "objectives", "cvss", "source_refs", "evidence_refs", "independent_verification_ref", "reproduction_ref")
    item.update(source_run_id=run_id, source_status=status)
    if status in {"verified", "confirmed"}:
        item.pop("missing_proof")
        if finding.get("closure_rationale"):
            item["closure_rationale"] = finding["closure_rationale"]
    item.update({k: finding[k] for k in fields if finding.get(k) is not None})
    for section, allowed in (
        ("validation", ("candidate_id", "status", "closure_reason", "evidence_refs", "missing_fact")),
        ("dependency", ("advisory_id", "package", "installed_version", "affected_use", "reachability")),
        ("verification", ("level", "source_validation_refs", "reproduction_ref")),
    ):
        source = finding.get(section)
        if isinstance(source, dict):
            facts = {k: source[k] for k in allowed if source.get(k) is not None}
            if facts:
                item[section] = facts
    return sanitized(item)


def review_context(cases, audit, advantage):
    """Preserve final authority and validated review links outside the native task."""
    from dossier_contract import dossier_hash

    by_id = {row["id"]: row for row in audit["final"]["findings"]}
    result = {}
    for case in cases:
        key, fid = case["id"], case["source_id"]
        source = advantage if key.startswith("advantage:") else audit
        ref = case.get("review_ref") or case.get("independent_verification_ref")
        review = case.get("validation", {})
        if ref:
            if ref != f"final-verification/results/{component(fid)}.json":
                raise ValueError("foreign live review reference")
            review = document(Path(source["scan_base"]), ref)
            if review.get("finding_id") != fid:
                raise ValueError("review does not match the selected finding")
            if case["artifact"] == "final-verification/findings.json":
                final = next(x for x in source["final"]["findings"] if x["id"] == fid)
                if review.get("dossier_review", {}).get("dossier_sha256") != dossier_hash(final):
                    raise ValueError("review does not match the corrected finding")
        sections = ("closure_reason", "primitive_results", "transition_results", "joint_conditions",
                    "objective_results", "evidence_refs", "status")
        dependencies = {}
        for dep in case.get("baseline_ids", []):
            row = by_id.get(dep)
            dependencies[dep] = (report_case({"id": "audit:" + dep, "title": row["title"], "missing_proof": ""},
                                              row, audit["run_id"], row.get("verdict", row.get("status")))
                                 if row else None)
        result[key] = sanitized({"source_run_id": source["run_id"], "claim_sha256": digest(case),
                                 "review_ref": ref, "review_sha256": digest(review) if review else None,
                                 "review": {k: review[k] for k in sections if k in review},
                                 "dependencies": dependencies,
                                 "unavailable": [k for k in sections if k not in review] +
                                                ["audit:" + k for k, v in dependencies.items() if v is None]})
    return result


def input_record(root, mode, engine, scope_path, declared, *, target=None, application=None, sources=None, cases=None, source_root=None, limitations=None, evidence=None):
    root = Path(root).resolve()
    assert_idle(root)
    settings = config(root)
    if settings["timeout_seconds"]:
        limitations = [*(limitations or []), "Legacy harness.live.timeout_seconds ignored for new live work."]
        settings["timeout_seconds"] = 0
    engine = engine or settings["default_engine"]
    if not selected_engines(engine) and mode != "verify":
        raise ValueError("discovery requires artex, antifox, strix, or both")
    scope = load_scope(root, scope_path, target=target, application=application)
    if application is not None and application != scope["application"]:
        raise ValueError("LiveScope.application differs from the selected source application: " + application)
    app = component(application or scope["application"])
    admitted, unexecuted = scope_endpoints(scope, declared)
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:12]
    area = "live-verification" if mode == "verify" else "live-assessment"
    output_area = "live-verifications" if mode == "verify" else "live-assessments"
    working = inside(root, root / "work" / area / run)
    output = inside(root, root / "scans" / app / output_area / run)
    for source in (sources or {}).values():
        if output.is_relative_to(Path(source)) or working.is_relative_to(Path(source)):
            raise ValueError("live output overlaps a completed publication")
    working.mkdir(parents=True, exist_ok=False)
    workspace = working / "probes"
    workspace.mkdir()
    data = {"schema_version": "2.0", "harness_root": str(root), "mode": mode, "engine": engine, "application": app,
            "run": run, "prepared_at": datetime.now(timezone.utc).isoformat(), "input": str(working / "input.json"),
            "workspace": str(workspace), "output": str(output), "scope": scope, "live_config": settings,
            "endpoints": admitted, "unexecuted_leads": unexecuted, "target": str(root / "target"),
            "source_root": source_root, "sources": sources or {}, "cases": cases or [], "limitations": limitations or []}
    data["live_protocol"] = 1
    if mode == "verify":
        from live_investigation import initialize
        data["reviewed_evidence"] = evidence or {}
        initialize(data)
        data["case_reconciliation"] = True  # Previously prepared runs can still finish.
    atomic_json(working / "input.json", data)
    return data


def prepared_reply(data):
    return {"run": data["run"], "input": data["input"], "workspace": data["workspace"], "output": data["output"],
            "mode": data["mode"], "engine": data["engine"], "scoped": True, "case_count": len(data["cases"]), "sources": list(data["sources"].values())}
