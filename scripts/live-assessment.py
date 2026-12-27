#!/usr/bin/env python3
"""Prepare discovery work and publish independently replayed live findings."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import quote

from advantage_contract import component, inside
from live_coverage import coverage_ledger, coverage_summary
from live_bundle import collect_docx, discovery_reviews, publication_directory, stage_sidecars
from live_contract import ROOT, atomic_json, checked_json, checked_publication, digest, public_url, safe_text, url_allowed
from live_intake import target_config, input_record, inventory, prepared_reply
from live_replay import helper_bytes
from report_bundle import publication_identity
from workflow_log import log_publication


def prepare(root, engine=None, scope_path=None, *, blind=False):
    target = target_config(root, require_source=False, blind=blind)
    declared = target["endpoints"]
    source = None if blind else inventory(root, optional=True)
    sources, limitations = {}, []
    if source:
        runs = root / "scans" / component(source["application_id"]) / "runs"
        for path in sorted(runs.glob("*/report/security-report.json"), reverse=True):
            try:
                value = publication_identity(path.parent.parent, require_complete=True)
                if value["execution_kind"] == "audit":
                    sources["audit"] = str(path.parent.parent.resolve())
                    break
            except (OSError, ValueError, KeyError, TypeError):
                continue
    else:
        limitations.append("No source inventory is attached. Source-backed findings require a later source audit.")
    data = input_record(root, "discover", engine, scope_path, declared, target=target,
                        application=source["application_id"] if source else None, sources=sources,
                        source_root=source["source_root"] if source else None, limitations=limitations)
    return prepared_reply(data)


def prose(value):
    return re.sub(r"([\\`*_{}\[\]()#+!|<>~])", r"\\\1", " ".join(str(value).split()))


def source_leads(data, results, bundle, report_sha256):
    reference = "scans/" + data["application"] + "/live-assessments/" + data["run"] + "/results.json"
    observations = {row["id"]: row for row in bundle["observations"]}
    out, covered = [], set()
    def add(fid, title, outcome, claim, locations, responses, candidates, ids):
        row = {"id": "LL-" + digest({"run": data["run"], "finding": fid})[:16], "live_run": data["run"], "finding_id": fid,
               "title": title, "outcome": outcome, "claim": claim, "source_locations": locations, "response_urls": responses,
               "candidate_urls": list(dict.fromkeys(candidates)), "observations": ids, "report_ref": reference,
               "report_sha256": report_sha256, "requires_fresh_source_review": True}
        checked_publication(row, "live-engine.schema.json", "source_lead")
        out.append(row)
    for row in results:
        covered.update(row["observations"])
        if row["outcome"] != "contradicted":
            candidates = [url for oid in row["observations"] for url in observations[oid]["urls"]]
            add(row["id"], row["title"], row["outcome"], row["attack_path"] + " " + row["impact"], row["source_locations"], row["response_urls"], candidates, row["observations"])
    for oid, row in observations.items():
        if oid not in covered:
            add(oid, row["title"], "unresolved", row["claim"], [], [], row["urls"], [oid])
    unexecuted = list(dict.fromkeys([public_url(row["url"]) for row in data.get("unexecuted_leads", [])] +
                  [url for row in observations.values() for url in row["urls"] if not url_allowed(data["scope"], url)]))
    for url in unexecuted:
        add("asset-" + digest(url)[:16], "Unexecuted asset " + url, "unresolved", "The asset is outside the declared live scope. Obtain an explicit scope change before testing it.", [], [], [url], [])
    return {"schema_version": "2.0", "application": data["application"], "run": data["run"], "leads": out}


def finish(root, run, bundle, *, host=None, cancelled=lambda: False):
    data = checked_json(root / "work/live-assessment" / component(run) / "input.json")
    out = inside(root, root / "scans" / component(data["application"]) / "live-assessments" / run)
    if data["output"] != str(out) or data["run"] != run or data["mode"] != "discover":
        raise ValueError("live assessment destination mismatch")
    if out.exists():
        raise ValueError("live assessment publication already exists")
    workspace = inside(root, root / "work/live-assessment" / run / "probes")
    results = checked_json(workspace / "results.json")
    if not isinstance(results, list):
        raise ValueError("results.json must be an array")
    discovery_reviews(data, results, bundle)
    coverage = coverage_ledger(data, results, bundle, host.state if host else None)
    if host and not cancelled():
        collect_docx(data, bundle, host, cancelled=cancelled)
    limitations = [*data["limitations"], *bundle["limitations"], *(text for receipt in bundle["receipts"] for text in receipt["limitations"])]
    lines = ["# Live assessment", "", "Application: " + prose(data["application"]), "", "Scope: `" + data["scope"]["sha256"] + "`", "",
             "Engine evidence: [receipts](engine-runs.json), [observations](observations.json), [reviews](engine-reviews.json), [metrics](metrics.json).", "",
             "[Source-review leads](source-review-leads.json) require fresh review in the next source audit."]
    for name, source in data["sources"].items():
        lines.append("- [" + prose(name) + " source report](" + quote(os.path.relpath(Path(source) / "report/security-report.md", out)) + ")")
    lines += ["", coverage_summary(coverage)]
    if not results:
        lines += ["", "No live finding was accepted for this assessment. Engine observations remain available as leads."]
    helpers = set()
    for row in results:
        helpers.update(row["scripts"])
        lines += ["", "## " + prose(row["id"] + " — " + row["title"]), "", "Outcome: " + row["outcome"] + ". Initial severity: " + row["severity"] + ".", "",
                  "Starting access: " + prose(row["attacker_access"]), "", "Crossed boundary: " + prose(row["crossed_boundary"]), "",
                  "Attack path: " + prose(row["attack_path"]), "", "Observation: " + prose(row["observation"]), "", "Impact: " + prose(row["impact"])]
        lines += ["- Response: " + prose(url) for url in row["response_urls"]]
        lines += ["- [" + prose(rid) + "](replays/" + quote(rid) + ".json)" for rid in row["replays"]]
    if limitations:
        lines += ["", "## Limitations", "", *["- " + prose(text) for text in dict.fromkeys(limitations)]]
    with publication_directory(root, out) as staged:
        for name in sorted(helpers):
            path, content = helper_bytes(workspace, name)
            dest = inside(staged, staged / name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            dest.chmod(path.stat().st_mode & 0o777)
        lines.extend(stage_sidecars(staged, data, bundle, results, prose))
        atomic_json(staged / "coverage.json", coverage)
        result = {"schema_version": "2.0", "execution_kind": "live-assessment", "publication_status": "complete", "application": data["application"],
                  "run": run, "engine": data["engine"], "scope_sha256": data["scope"]["sha256"], "findings": results,
                  "attachments": [], "limitations": list(dict.fromkeys(limitations))}
        encoded = atomic_json(staged / "results.json", result)
        leads = source_leads(data, results, bundle, hashlib.sha256(encoded).hexdigest())
        atomic_json(staged / "source-review-leads.json", leads)
        (staged / "report.md").write_text("\n".join(lines) + "\n")
    log_publication("live", run, "report", str(out / "results.json"))
    return out / "report.md"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--engine", choices=("artex", "antifox", "strix", "both"))
    p.add_argument("--scope", type=Path)
    p.add_argument("--blind", action="store_true", help="Exclude source inventory and prior audit links")
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(ROOT, args.engine, args.scope, blind=args.blind)))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, "[live-assessment] " + str(exc) + "\n")
