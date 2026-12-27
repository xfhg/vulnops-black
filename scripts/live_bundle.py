"""Validate replay authority and stage immutable live-engine sidecars."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
import re
import zipfile
from tempfile import TemporaryDirectory

from advantage_contract import inside
from live_contract import atomic_json, checked_json, checked_publication, digest, operator_files, public_url, safe_text, url_allowed
from live_host import STATE
from live_replay import helper_bytes, scope_hash
from live_assignments import aggregate, history
from live_coverage import check_session_evidence
from live_risk import check_assessment, reporting, report_lines
from live_supervisor import private_records


@contextmanager
def publication_directory(root, out):
    with operator_files(root):
        inside(root, out).parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=out.parent) as staging:
            yield Path(staging)
            Path(staging).rename(out)


def load_records(data, state=STATE):
    record = history(data, state) if data.get("investigation_version") else None
    if record:
        receipts, observations, owners = aggregate(data, state, record)
    else:
        # An operator may stop before the first assignment. No proof can be admitted in that case.
        receipts, observations = private_records(data, state, complete=not data.get("investigation_version"))
        if data.get("investigation_version") and receipts:
            raise ValueError("missing investigation history for existing native receipts")
        owners = {}
    replay_dir = Path(state) / "runs" / data["run"] / "replays"
    replays, replay_helpers = {}, {}
    for path in sorted(replay_dir.glob("RP-*.json")):
        row = checked_publication(checked_json(path), "live-engine.schema.json", "replay")
        if row["run"] != data["run"] or row["input_sha256"] != digest(data) or row["scope_sha256"] != scope_hash(data) or path.name != row["id"] + ".json":
            raise ValueError("replay receipt belongs to a different live run")
        helper = inside(replay_dir, replay_dir.parent / row["helper_artifact"]).read_bytes()
        if hashlib.sha256(helper).hexdigest() != row["script_sha256"]:
            raise ValueError("archived replay helper integrity check failed")
        if data.get("investigation_version") and (not record or row.get("assignment") not in {a["id"] for a in record["assignments"]}):
            raise ValueError("unassigned replay")
        if "parts" in row or "parts_sha256" in row:
            if not row.get("parts") or digest(row["parts"]) != row.get("parts_sha256"):
                raise ValueError("incomplete replay manifest")
            for number, part in enumerate(row["parts"], 1):
                ref = f"replays/{row['id']}-{number}.part"
                file = inside(replay_dir, replay_dir.parent / ref)
                if part["path"] != ref or digest(checked_json(file)) != part["sha256"]:
                    raise ValueError("changed replay part")
                replay_helpers[ref] = file.read_bytes()
        replay_helpers[row["helper_artifact"]] = helper
        replays[row["id"]] = row
    return {"history": record, "owners": owners, "receipts": receipts, "observations": observations, "replays": replays, "replay_helpers": replay_helpers, "reviews": [], "attachments": [], "limitations": []}


def list_of_ids(value, label):
    if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value) or len(value) != len(set(value)):
        raise ValueError(label + " must be a list of unique strings")
    return value


def check_replays(data, bundle, ids, outcome, scripts, response_urls):
    ids = list_of_ids(ids, "replays")
    scripts = list_of_ids(scripts, "scripts")
    urls = list_of_ids(response_urls, "response_urls")
    observed = set()
    decisive = []
    for rid in ids:
        row = bundle["replays"].get(rid)
        if row is None:
            raise ValueError("unknown replay receipt: " + rid)
        if row["script"] not in scripts:
            raise ValueError("replay helper is not attached to its result")
        _, content = helper_bytes(data["workspace"], row["script"])
        if hashlib.sha256(content).hexdigest() != row["script_sha256"]:
            raise ValueError("replay helper differs from the executed bytes")
        result = row["result"]
        if row["exit_code"] == 0 and not row["limitation"] and result["outcome"] == outcome:
            observed.update(result["response_urls"])
            decisive.append(rid)
    if outcome != "unresolved":
        if not decisive or not urls or not set(urls) <= observed:
            raise ValueError("a decisive engine finding needs a successful independent replay of every claimed response")
        if data.get("scope") and not all(url_allowed(data["scope"], url) for url in urls):
            raise ValueError("a decisive finding names an out-of-scope response")
    return decisive


def check_result(data, row, bundle, ids):
    decisive = check_replays(data, bundle, ids, row["outcome"], row["scripts"], row["response_urls"])
    if row.get("method") == "browser" and row["outcome"] != "unresolved":
        for rid in decisive:
            check_session_evidence(bundle["replays"][rid], "browser", row["outcome"] == "reproduced")
    check_assessment(data, row, decisive, bundle["replays"])
    return decisive


def verify_reviews(data, results, bundle):
    by_id = {row["id"]: row for row in bundle["observations"]}
    case_results = {case: row for row in results for case in row["cases"]}
    case_replays = []
    assigned = {}
    used = set()
    for row in results:
        urls = set(row["response_urls"])
        ids = row.get("replays")
        if ids is None:
            # Legacy single-use helpers can be matched without operator bookkeeping.
            ids = [rid for rid, replay in bundle["replays"].items()
                   if replay["script"] in row["scripts"] and replay["result"]["outcome"] == row["outcome"]
                   and urls.intersection(replay["result"]["response_urls"])]
            if len(ids) > 1:
                raise ValueError("ambiguous case evidence: specify the exact replay IDs")
        if ids and "replay_status" in row:
            raise ValueError("a recorded independent replay cannot be marked pending, unavailable or not performed")
        decisive = check_result(data, row, bundle, ids)
        if used.intersection(ids):
            raise ValueError("a replay cannot prove separate results, group cases sharing the same effect")
        if row["outcome"] != "unresolved" and (decisive != ids or any(
                not urls.intersection(bundle["replays"][rid]["result"]["response_urls"]) for rid in ids)):
            raise ValueError("unrelated replay for this case")
        used.update(ids)
        for case in row["cases"]:
            assigned[case] = set(ids)
        record = {"cases": row["cases"], "outcome": row["outcome"], "replays": ids}
        checked_publication(record, "live-engine.schema.json", "case_replay")
        case_replays.append(record)
    bundle["case_replays"] = case_replays
    path = Path(data["workspace"]) / "engine-reviews.json"
    reviews = checked_json(path) if path.is_file() else []
    if not isinstance(reviews, list):
        raise ValueError("engine-reviews.json must be an array")
    seen = set()
    for review in reviews:
        checked_publication(review, "live-engine.schema.json", "review")
        oid = review["observation_id"]
        if oid not in by_id or oid in seen:
            raise ValueError("duplicate or unknown engine observation review")
        seen.add(oid)
        cases = list_of_ids(review["cases"], "review cases")
        if oid in bundle.get("owners", {}) and not set(cases) <= set(bundle["owners"][oid]["cases"]):
            raise ValueError("review cites another assignment")
        if not set(cases) <= set(case_results):
            raise ValueError("engine review maps to an unknown source case")
        if review["outcome"] != "unresolved" and not cases:
            raise ValueError("an accepted verification observation must identify its source case")
        for case in cases:
            row = case_results[case]
            if review["outcome"] != "unresolved" and row["outcome"] != review["outcome"]:
                raise ValueError("engine review differs from the source case outcome")
            if not set(review["replays"]) <= assigned[case]:
                raise ValueError("engine review cites another case's replay")
            check_replays(data, bundle, review["replays"], review["outcome"], row["scripts"], row["response_urls"])
        if not cases and review["replays"]:
            raise ValueError("unmapped observations cannot claim accepted replays")
    # Unreviewed engine output remains visible and cannot become proof.
    reviews.extend({"observation_id": oid, "cases": [], "outcome": "unresolved", "replays": []} for oid in by_id if oid not in seen)
    bundle["reviews"] = reviews
    return bundle


def discovery_reviews(data, results, bundle):
    known = {row["id"] for row in bundle["observations"]}
    seen, finding_ids, used, reviews = set(), set(), set(), []
    for row in results:
        checked_publication(row, "live-engine.schema.json", "discovery")
        if row["id"] in finding_ids:
            raise ValueError("duplicate discovery finding ID")
        finding_ids.add(row["id"])
        ids = list_of_ids(row["observations"], "observations")
        if not ids or not set(ids) <= known or seen.intersection(ids):
            raise ValueError("discovery has duplicate, missing, or unknown engine observations")
        seen.update(ids)
        row["response_urls"] = list(dict.fromkeys(public_url(url) for url in row["response_urls"]))
        check_result(data, row, bundle, row["replays"])
        if used.intersection(row["replays"]):
            raise ValueError("a replay cannot prove separate findings, group observations sharing the same effect")
        used.update(row["replays"])
        for source in row["source_locations"]:
            p = Path(source.split(":", 1)[0])
            if p.is_absolute() or ".." in p.parts or not source or "\\" in source:
                raise ValueError("source-review locations must be relative to the application source root")
        reviews.extend({"observation_id": oid, "cases": [row["id"]], "outcome": row["outcome"], "replays": row["replays"]} for oid in ids)
    reviews.extend({"observation_id": oid, "cases": [], "outcome": "unresolved", "replays": []} for oid in sorted(known - seen))
    bundle["reviews"] = reviews
    return bundle


def accepted_antifox(bundle):
    observations = {row["id"]: row for row in bundle["observations"]}
    selected = {}
    for review in bundle["reviews"]:
        row = observations[review["observation_id"]]
        if row["engine"] == "antifox" and review["outcome"] == "reproduced" and review["cases"]:
            selected.setdefault(row["task_id"], set()).add(row["finding_id"])
    return {task: sorted(ids, key=int) for task, ids in selected.items()}


def valid_docx(content):
    if len(content) > 32 * 1024 * 1024:
        raise ValueError("native DOCX exceeds the attachment limit")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        names = {row.filename for row in archive.infolist()}
        if not {"[Content_Types].xml", "word/document.xml"} <= names or sum(row.file_size for row in archive.infolist()) > 64 * 1024 * 1024:
            raise ValueError("AntiFox returned an invalid or oversized DOCX")


def collect_docx(data, bundle, host, *, cancelled=lambda: False):
    for task, ids in accepted_antifox(bundle).items():
        # Empty IDs mean all findings in AntiFox 2.1.0. No request is made for [] .
        if not ids:
            continue
        key = digest({"task": task, "finding_ids": ids, "locale": "en-US"})[:20]
        saved = host.state / "runs" / data["run"] / ("antifox-" + key + ".docx")
        client, attempted = None, False
        try:
            if saved.is_file():
                content = saved.read_bytes()
            else:
                with host.model_access() as g:
                    host.check_gateway()
                    attempted = True
                    client = host.start("antifox")
                    selected = client.task(task)
                    owner = next((r["run"] for r in bundle["receipts"] if r["engine"] == "antifox" and r["task_id"] == task), data["run"])
                    if selected.get("name") != "vulnops-" + owner + "-antifox":
                        raise ValueError("AntiFox DOCX task ownership mismatch")
                    client.configure(g)
                    host.firewall(provider=True)
                    content = client.export_docx(task, ids, cancelled=cancelled)
                valid_docx(content)
                temporary = saved.with_suffix(".tmp")
                temporary.write_bytes(content)
                temporary.chmod(0o600)
                temporary.replace(saved)
            valid_docx(content)
            # ZIP structure checks cannot sanitize native content, metadata or embeds.
            bundle["limitations"].append("AntiFox DOCX retained in private engine storage. Only sanitized evidence is published.")
        except Exception as exc:
            bundle["limitations"].append("AntiFox native report unavailable: " + safe_text(str(exc), 500))
        finally:
            if attempted:
                host.cleanup("antifox", client, task)
    return bundle


def metrics(data, bundle, results):
    usage = {}
    elapsed = 0.0
    for receipt in bundle["receipts"]:
        for key, value in receipt["usage"].items():
            usage[key] = usage.get(key, 0) + value
        if receipt["finished_at"] and receipt["started_at"]:
            elapsed += max(0, (datetime.fromisoformat(receipt["finished_at"]) - datetime.fromisoformat(receipt["started_at"])).total_seconds())
    accepted = [row for row in results if row["outcome"] == "reproduced"]
    accepted_ids = {key for row in accepted for key in (row["cases"] if "cases" in row else [row["id"]])}
    duplicates = 0
    for row in results:
        if "cases" in row:
            observations = {r["observation_id"] for r in bundle["reviews"] if set(row["cases"]).intersection(r["cases"])}
        else:
            observations = row["observations"]
        duplicates += max(0, len(observations) - 1)
    operator = {"operator_minutes": None, "baseline_operator_minutes": None, "material_findings_missed_by_direct": []}
    path = Path(data["workspace"]) / "operator-metrics.json"
    if path.is_file():
        supplied = checked_json(path)
        if not isinstance(supplied, dict) or set(supplied) - set(operator):
            raise ValueError("invalid operator-metrics.json")
        operator.update(supplied)
        for key in ("operator_minutes", "baseline_operator_minutes"):
            if operator[key] is not None and (type(operator[key]) not in {int, float} or not math.isfinite(operator[key]) or operator[key] < 0):
                raise ValueError(key + " must be a nonnegative measured number")
        missed = list_of_ids(operator["material_findings_missed_by_direct"], "material findings")
        if not set(missed) <= accepted_ids:
            raise ValueError("a finding missed by direct testing must be accepted in this run")
    if data.get("investigation_version") and (operator["material_findings_missed_by_direct"] or operator["baseline_operator_minutes"] is not None):
        raise ValueError("use independent matched reviews to measure operator value")
    measured = any(row.get("replays") for row in bundle.get("case_replays", results))
    attempts = [row for row in bundle["replays"].values() if not row["script"].startswith("helpers/guided/")]
    return {"accepted_findings": len(accepted) if measured else None,
            "engine_elapsed_seconds": round(elapsed, 2), "model_usage": usage,
            "duplicate_observations": duplicates,
            "failed_reproductions": sum(row["exit_code"] != 0 or row["result"]["outcome"] != "reproduced"
                                        for row in attempts) if attempts else None,
            **operator, "pilot_result": "pending"}


def stage_sidecars(staged, data, bundle, results, prose):
    for row in bundle["reviews"]:
        checked_publication(row, "live-engine.schema.json", "review")
    atomic_json(staged / "scope.json", data.get("scope") or {"authorization": "operator_host",
                "endpoints": [public_url(e["url"]) for e in data["endpoints"]]})
    atomic_json(staged / "engine-runs.json", {"schema_version": "2.0", "run": data["run"], "scope_sha256": scope_hash(data), "receipts": bundle["receipts"]})
    atomic_json(staged / "observations.json", bundle["observations"])
    atomic_json(staged / "engine-reviews.json", bundle["reviews"])
    if data["mode"] == "verify":
        atomic_json(staged / "case-replays.json", bundle.get("case_replays", []))
    for rid, row in bundle["replays"].items():
        atomic_json(staged / "replays" / (rid + ".json"), row)
    for relative, content in bundle.get("replay_helpers", {}).items():
        dest = inside(staged / "replays", staged / relative)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
    atomic_json(staged / "attachments.json", [])
    review = reporting(data, bundle, results)
    # Compare like-for-like trials without publishing source data or per-run paths.
    comparison = {"mode": data["mode"], "engine": data["engine"],
                  "inputs_sha256": digest({key: data.get(key) for key in ("scope", "endpoints", "cases")})}
    summary = {**metrics(data, bundle, results), **review, "comparison": comparison}
    lines = report_lines(review, prose)
    if data.get("investigation_version"):
        from live_metrics import summarize
        summary.update(summarize(data, bundle, results))
        lines.extend(["", "## Verification effort", "",
                      "{covered_requirements} of {total_requirements} requirements have evidence of proof or contradiction. "
                      "{recovered_requirements} gaps closed on follow-up. {assignments} assignments and "
                      "{replay_attempts} replay attempts.".format(**summary),
                      "Operator value requires a matched independent comparison. It does not block release."])
    atomic_json(staged / "metrics.json", summary)
    return lines
