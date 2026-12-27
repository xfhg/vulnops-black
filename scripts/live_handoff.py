"""Admit immutable runtime leads without granting them source-proof authority."""
from __future__ import annotations

import hashlib
from pathlib import Path

from advantage_contract import component, inside
from evidence_refs import validate_evidence_refs
from live_contract import atomic_json, checked_json, checked_publication

INDEX = "sast/live-source-leads.json"
REVIEWS = "sast/live-source-lead-reviews.json"


def read_index(scan, context):
    value = checked_publication(checked_json(Path(scan) / INDEX), "live-source-leads.schema.json")
    if value["run"] != context["run_id"]:
        raise ValueError("retained live-lead snapshot belongs to another audit")
    return value


def admit(root, scan, context, *, include_new=True):
    scan = Path(scan)
    destination = scan / INDEX
    if destination.exists():
        return read_index(scan, context)
    if context.get("scan_base") and Path(context["scan_base"]).resolve() != scan.resolve():
        raise ValueError("live-lead admission belongs to a different source audit")
    manifest = scan / "run-manifest.json"
    if manifest.is_file() and checked_json(manifest).get("status") == "complete":
        raise ValueError("cannot add live leads to a completed source audit")
    application = context.get("repo_id") or context.get("application_id")
    leads = []
    if application and include_new:
        app = inside(root, Path(root) / "scans" / component(application))
        paths = [(kind, path) for kind in ("live-assessment", "live-verification")
                 for path in sorted(inside(app, app / (kind + "s")).glob("*/source-review-leads.json"))]
        for kind, path in paths:
            path = inside(app, path)
            source = checked_publication(checked_json(path), "live-source-leads.schema.json")
            report_path = path.with_name("results.json")
            report = checked_json(report_path)
            if source["application"] != application or source["run"] != path.parent.name or report.get("application") != application or report.get("run") != source["run"] or report.get("publication_status") != "complete" or report.get("execution_kind") != kind:
                raise ValueError("invalid completed live-assessment lead source")
            report_hash = hashlib.sha256(report_path.read_bytes()).hexdigest()
            if kind == "live-verification":
                from live_related import source_leads
                if source_leads(report, report_hash) != source:
                    raise ValueError("verification leads differ from the published discoveries")
            expected_ref = report_path.relative_to(root).as_posix()
            for lead in source["leads"]:
                if lead["live_run"] != source["run"] or lead["report_ref"] != expected_ref or lead["report_sha256"] != report_hash:
                    raise ValueError("live lead does not match its immutable publication")
                leads.append(lead)
    if len({row["id"] for row in leads}) != len(leads):
        raise ValueError("duplicate historical live lead ID")
    value = {"schema_version": "2.0", "run": context["run_id"], "application": application or "unknown", "leads": leads}
    checked_publication(value, "live-source-leads.schema.json")
    atomic_json(destination, value)
    return value


def reviews(scan, context, threat, index, *, historical=False):
    if not index["leads"]:
        return []
    value = checked_publication(checked_json(Path(scan) / REVIEWS), "live-source-leads.schema.json", "reviews")
    if value["run"] != context["run_id"]:
        raise ValueError("live-lead reviews belong to another audit")
    known = {row["id"] for row in index["leads"]}
    questions = {row["id"] for row in threat["investigation_questions"]}
    mappings = {row["question_id"] for row in threat["hunt_mappings"]}
    seen = set()
    for row in value["reviews"]:
        if row["lead_id"] not in known or row["lead_id"] in seen:
            raise ValueError("duplicate or unknown source-reviewed live lead")
        seen.add(row["lead_id"])
        if not set(row["question_ids"]) <= questions & mappings:
            raise ValueError("live lead has no source-backed hunt mapping")
        if row["disposition"] == "scheduled" and (not row["source_refs"] or not row["question_ids"]):
            raise ValueError("scheduled live leads require fresh source anchors and registered questions")
        if row["disposition"] == "not_applicable" and not row["source_refs"]:
            raise ValueError("an inapplicable live lead requires the source establishing that conclusion")
        if row["disposition"] != "scheduled" and row["question_ids"]:
            raise ValueError("unscheduled live lead cannot own hunt questions")
        validate_evidence_refs(Path(scan), Path(context.get("source_root") or context["repo_path"]), context.get("repositories", []),
                               row["source_refs"], owner="live_source_lead_reviews", kind="source", historical=historical)
    if seen != known:
        raise ValueError("every admitted live lead requires a fresh source-review disposition")
    return value["reviews"]


def validate_plan_handoff(root, scan, context, plan, threat):
    if not plan.get("live_source_leads_ref"):
        return
    if plan["live_source_leads_ref"] != INDEX:
        raise ValueError("invalid hunt-plan live-lead reference")
    index = read_index(scan, context)
    if plan.get("live_source_lead_reviews") != reviews(scan, context, threat, index, historical=True):
        raise ValueError("hunt plan differs from its owned live-lead source reviews")
