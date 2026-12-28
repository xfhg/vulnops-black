#!/usr/bin/env python3
"""Prepare a live red-team follow-up and publish its per-finding observations."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote, unquote, urlsplit
from uuid import uuid4

from advantage_contract import inside, component
from artifact_policy import DEFAULT_ARTIFACT_LIMIT, publication_content_error
from dossier_contract import dossier_hash, validate_publication_schema
from remediation_common import atomic_json
from report_bundle import artifact_value, document, publication_identity, read_publication
from live_intake import target_config, declared_endpoints, input_record, prepared_reply, report_case
from live_contract import scope_file, selected_engines
from live_investigation import check_version

ROOT = Path(__file__).resolve().parents[1]
SAST = "sast/verified-findings.json"
FINAL = "final-verification/findings.json"


def network_route(url):
    parts = urlsplit(url)
    if (not parts.scheme or parts.scheme == "file" or not parts.hostname or parts.port == 0
            or parts.username is not None or re.search(r"[\s\\\x00-\x1f\x7f]", url)):
        raise ValueError("expected a network URL with a host and no embedded credentials")
    port = parts.port or {"https": 443, "http": 80, "wss": 443, "ws": 80}.get(parts.scheme)
    return (parts.scheme, parts.hostname, port), parts.path.rstrip("/")


def public_url(url):
    return re.split(r"[?#]", url, maxsplit=1)[0]


def responding_endpoint(url, routes):
    origin, path = network_route(url)
    # A traversal or encoded separator can be the very thing being tested. Record
    # its literal response URL and identify the peer without guessing a backend route.
    decoded = unquote(path)
    if not (re.search(r"%2f|%5c|%25", path, re.I) or "//" in decoded or {"..", "."}.intersection(decoded.split("/"))):
        matches = []
        for name, (host, route) in routes.items():
            prefix = unquote(route)
            if host == origin and (decoded == prefix or decoded.startswith(prefix + "/")):
                matches.append((len(prefix), name))
        if matches:
            return max(matches)[1]
    return urlsplit(url)._replace(path="", query="", fragment="").geturl()


def endpoints(root):
    return declared_endpoints(root)


def discover(runs, kind, baseline=None):
    """Harness run directory names begin with the execution's UTC timestamp."""
    matches = []
    for report in runs.glob("*/report/security-report.json"):
        base = inside(runs, report.parent.parent)
        try:
            publication = publication_identity(base, require_complete=True)
        except (ValueError, OSError, KeyError, TypeError):
            # Incomplete and unavailable siblings cannot supply a completed publication.
            continue
        if publication["execution_kind"] != kind:
            continue
        if kind == "advantage" and (publication.get("mode") == "actions" or baseline_id(publication) != baseline):
            continue
        matches.append(base)
    return max(matches, key=lambda base: base.name, default=None)


def baseline_id(publication):
    return (publication.get("baseline") or {}).get("execution_id") or (publication.get("source") or {}).get("source_run_id")


def ordinary_cases(audit, *, from_audit=False):
    base, final = Path(audit["scan_base"]), audit["final"]
    cases = []
    claimed = set()
    decided = {row["id"] for row in final["findings"] + final.get("rejections", [])}
    for claim in final.get("input_claims", []):
        path, _, sid = claim["input_ref"].replace("#", ":", 1).partition(":")
        if path == SAST and (decided.intersection(claim["finding_ids"]) or claim["disposition"] == "rejected"):
            claimed.add(sid)
    for finding in final["findings"]:
        for ref in finding.get("source_refs", []):
            if ref.get("kind") == "sast":
                claimed.add(ref.get("source_id"))
        status = finding.get("verdict", finding.get("status"))
        if status == "needs_environment" or (from_audit and status in {"confirmed", "verified"}):
            cases.append(case("audit", finding, FINAL, finding.get("closure_rationale", ""),
                              publication=audit, status=status))
    limitations = []
    if (base / SAST).is_file():
        rows = artifact_value(base, SAST)
        if not isinstance(rows, list):
            raise ValueError(f"{SAST} must be an array")
        by_id = None
        for row in rows:
            if row["id"] in claimed or row.get("verification_level") != "environment_required":
                continue
            review = row.get("validation")
            if not review and (base / "sast/validation-results.json").is_file():
                if by_id is None:
                    by_id = {r["candidate_id"]: r for r in artifact_value(base, "sast/validation-results.json")}
                review = by_id.get(row["id"])
            if not review or review.get("candidate_id") != row["id"] or review.get("status") not in {"source_verified", "environment_required"}:
                limitations.append(f"SAST case {row['id']} lacks a supporting source review.")
                continue
            cases.append(case("sast", dict(row, validation=review), SAST, review.get("closure_reason", ""),
                              publication=audit, status=row["verification_level"]))
    else:
        limitations.append("SAST supporting records are unavailable in the supplied ordinary publication.")
    return cases, limitations


def case(kind, row, artifact, reason, *, publication=None, status=None):
    item = {"id": f"{kind}:{row['id']}", "title": row["title"], "artifact": artifact,
            "source_id": row["id"], "missing_proof": reason}
    if row.get("severity") is not None:
        item["severity"] = row["severity"]
    if publication:
        return report_case(item, row, publication["run_id"], status)
    return item


def advantage_cases(publication, *, from_audit=False):
    base = Path(publication["scan_base"])
    final = publication["final"]
    cases = []
    if from_audit:
        # The final report contains accepted corrections. Synthesis may be stale.
        links = {row["finding_id"]: row for row in final.get("links", [])}
        for row in final["findings"]:
            status = row.get("verdict", row.get("status"))
            if status not in {"confirmed", "verified"}:
                continue
            item = case("advantage", row, FINAL, "", publication=publication, status=status)
            link = links.get(row["id"], {})
            item.update(baseline_ids=link.get("baseline_ids", []), source_view=link.get("source_view"))
            cases.append(item)
    reviews = [r for r in final.get("reviews", []) if r["status"] == "needs_environment"]
    if not reviews:
        return cases
    synthesis = document(base, "synthesis/findings.json")
    dossiers = {f["id"]: f for f in synthesis["findings"]}
    links = {row["finding_id"]: row for row in synthesis.get("links", [])}
    for row in reviews:
        fid = component(row["finding_id"])
        ref = f"final-verification/results/{fid}.json"
        if ref != row["artifact_ref"]:
            raise ValueError(f"{fid} has a foreign Advantage review")
        review = document(base, ref)
        if (review["finding_id"] != fid or review["status"] != "needs_environment"
                or review["dossier_review"]["dossier_sha256"] != dossier_hash(dossiers[fid])
                or hashlib.sha256((base / ref).read_bytes()).hexdigest() != row["sha256"]):
            raise ValueError(f"{fid} differs from its published Advantage review")
        item = case("advantage", dossiers[fid], "synthesis/findings.json", review["closure_reason"],
                    publication=publication, status=review["status"])
        item.update(review_ref=ref, baseline_ids=links.get(fid, {}).get("baseline_ids", []),
                    source_view=links.get(fid, {}).get("source_view"))
        cases.append(item)
    return cases


def prepare(root, audit_path=None, advantage_path=None, *, engine="direct", scope_path=None, case_id=None, from_audit=False):
    selected_engines(engine)  # Validate even when no case is eligible.
    session = os.environ.get("VULNOPS_LAUNCHER_SESSION_ID")
    pointer = Path(os.environ.get("VULNOPS_AUDIT_CONTEXT", root / ".harness/audit-context.json"))
    if session and pointer.is_file() and document(pointer.parent, pointer.name).get("launcher_session_id") == session:
        raise ValueError("finish or close this session's ordinary audit before live verification")
    target = target_config(root)
    declared = target["endpoints"]
    args = [sys.executable, str(ROOT / "scripts/target-inventory.py"), str(root / "target")]
    if os.environ.get("VULNOPS_APPLICATION_NAME"):
        args += ["--application-name", os.environ["VULNOPS_APPLICATION_NAME"]]
    inventory = json.loads(subprocess.check_output(args, text=True))
    app = component(inventory["application_id"])
    if target.get("application", app) != app:
        raise ValueError("context/target.json application differs from the selected audit")

    def read_source(path, kind):
        identity = publication_identity(Path(path), expected_kind=kind, require_complete=True)
        # Retired reports predate the Markdown digest field. Keep their original intake path.
        strict = from_audit or "markdown_sha256" in identity or "publication_method" in identity
        publication = read_publication(Path(path), expected_kind=kind, require_complete=True, validate_evidence=strict)
        if publication["repository"] != inventory["application_name"]:
            raise ValueError(f"{kind} repository differs from the selected application")
        return publication

    app_root = inside(root, root / "scans" / app)
    audit_path = audit_path or discover(app_root / "runs", "audit")
    if not audit_path:
        raise ValueError("no completed ordinary audit for this application; supply its directory to /verify-live")
    audit = read_source(audit_path, "audit")
    sources = {"audit": audit["scan_base"]}
    advantage_path = advantage_path or discover(Path(audit["scan_base"]).parent, "advantage", audit["run_id"])
    followup = read_source(advantage_path, "advantage") if advantage_path else None
    if followup and (followup.get("mode") == "actions" or baseline_id(followup) != audit["run_id"]):
        raise ValueError("select an Advantage investigation linked to this ordinary audit")
    cases, limitations = ordinary_cases(audit, from_audit=from_audit)
    if followup:
        cases.extend(advantage_cases(followup, from_audit=from_audit))
        sources["advantage"] = followup["scan_base"]
    if len(cases) != len({c["id"] for c in cases}):
        raise ValueError("duplicate live case in audited inputs")
    if case_id is not None:
        cases = [item for item in cases if item["id"] == case_id]
        if not cases:
            raise ValueError("requested case is not eligible in the selected audit and investigation")
        limitations.append("This verification covers only the requested case.")
    from live_intake import review_context
    evidence = review_context(cases, audit, followup)
    # Empty audits use the ordinary publisher without resolving a single host.
    if cases and (from_audit or engine != "direct" or target.get("exclusions") or scope_file(root, scope_path)):
        data = input_record(root, "verify", engine, scope_path, declared, target=target, application=app, sources=sources, cases=cases,
                            source_root=inventory["source_root"], limitations=limitations, evidence=evidence)
        return prepared_reply(data)
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:12]
    output = inside(root, app_root / "live-verifications" / run)
    working = inside(root, root / "work/live-verification" / run)
    for source in sources.values():
        if output.is_relative_to(source) or working.is_relative_to(source):
            raise ValueError("live verification output overlaps a completed publication")
    data = {"schema_version": "2.0", "application": app, "run": run, "sources": sources,
            "endpoints": declared, "source_root": inventory["source_root"], "target": str(root / "target"),
            "output": str(output), "cases": cases, "limitations": limitations, "reviewed_evidence": evidence}
    working.mkdir(parents=True, exist_ok=False)
    workspace = working / "probes"
    workspace.mkdir()
    if cases:
        from live_investigation import initialize
        data.update(harness_root=str(root), mode="verify", engine=engine, case_reconciliation=True,
                    input=str(working / "input.json"), workspace=str(workspace),
                    prepared_at=datetime.now(timezone.utc).isoformat())
        initialize(data)
    atomic_json(working / "input.json", data)
    if not cases:
        atomic_json(workspace / "results.json", [])
        finish(root, run)
    return {"run": run, "input": str(working / "input.json"), "workspace": str(workspace), "output": str(output),
            "case_count": len(cases), "sources": list(sources.values())}


def direct_action(root, run, action, helper=None, *, cwd=None, command=None):
    """Run without privilege. Only unscoped probes retain host networking."""
    from types import SimpleNamespace
    from live_assignments import bind, stop, stopped
    from live_replay import bounded_process, direct_command, host_process, replay
    from live_supervisor import ownership, owns_run
    working = inside(root, root / "work/live-verification" / component(run))
    data = document(working, "input.json")
    check_version(data, working)
    if (data["run"] != run or data["engine"] != "direct" or data.get("scope")
            or data["workspace"] != str(working / "probes") or data["harness_root"] != str(root)):
        raise ValueError("invalid direct execution owner")
    host = SimpleNamespace(state=working / "authority")
    revoked = host.state / "revoked-owner.json"
    if action == "cancel":
        try:
            stop(host.state, run)
        except (OSError, ValueError):
            # This authority directory belongs only to the validated direct run.
            # Revoke the live lease without writing new data or signalling a PID
            # from an operator-writable file. Keep the fault visible to the caller.
            lease = host.state / "current-run.json"
            if lease.is_file() and document(host.state, lease.name).get("run") == run:
                try:
                    lease.replace(revoked)
                except OSError:
                    lease.unlink(missing_ok=True)
            raise
        return {"cancelled": True}

    def cancelled():
        if revoked.exists() or stopped(host.state, run):
            return True
        if not owns_run(host.state, run):
            stop(host.state, run)
            return True
        return False

    with ownership(data, host.state, working / "direct.lock"):
        if cancelled():
            raise InterruptedError("direct run was cancelled or lost its owner")
        if action == "shell":
            if stopped(host.state, run) or Path(data["output"]).exists():
                raise ValueError("direct run is closed")
            argv = ["/bin/bash", "-o", "pipefail", "-c",
                    '/bin/bash -c "$1" 2>&1 | python3 -I /redact-output.py --stream', "live-verification", command]
            args, env = direct_command(data, argv, cwd=cwd, redact=True)
            code, output = bounded_process(args, env=env, cancelled=cancelled)
            sys.stdout.buffer.write(output)
            return code if 0 <= code <= 255 else 1
        if action == "continue":
            from live_gaps import dispatch
            return dispatch(data, host, follow=True, cancelled=cancelled)
        bind(data, host.state)
        return replay(data, host, helper, runner=host_process, cancelled=cancelled)


def prose(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("each result needs a nonempty attack path and observation")
    return re.sub(r"([\\`*_{}\[\]()#+!|<>~])", r"\\\1", " ".join(value.split()))


def finish(root, run, *, bundle=None, host=None, cancelled=lambda: False):
    working = inside(root, root / "work/live-verification" / component(run))
    data = document(working, "input.json")
    if not data.get("scope"):
        from live_supervisor import host_lock
        with host_lock(working / "authority", working / "direct.lock"):
            return _publish(root, run, data, bundle, host, cancelled)
    return _publish(root, run, data, bundle, host, cancelled)


def _publish(root, run, data, bundle, host, cancelled):
    check_version(data, root / "work/live-verification" / run)
    out = inside(root, root / "scans" / component(data["application"]) / "live-verifications" / run)
    if data["output"] != str(out) or data["run"] != run:
        raise ValueError("live verification destination mismatch")
    if out.exists():
        raise ValueError("live verification publication already exists")
    workspace = inside(root, root / "work/live-verification" / run / "probes")
    results = artifact_value(workspace, "results.json")
    error = publication_content_error(results)
    if error:
        raise ValueError(error)
    if not isinstance(results, list):
        raise ValueError("results.json must be an array")
    remaining = {row["id"] for row in data["cases"]}
    routes = {public_url(item["url"]): network_route(item["url"]) for item in data["endpoints"]}
    attachments = set()
    sources = {}
    lines = ["# Live verification", ""]
    if data["cases"] and data.get("investigation_version", 0) < 2:
        lines.extend(["Legacy verification · This run predates role and event evidence checks.", ""])
    for kind, source in data["sources"].items():
        relative = os.path.relpath(Path(source) / "report/security-report.md", out)
        sources[kind] = str(Path(relative).with_suffix(".json"))
        lines.append(f"- [{kind.capitalize()} report]({quote(relative)})")
    lines.extend(["", *map(prose, data["limitations"])])
    if not remaining:
        lines.append("No environment-dependent cases were identified in the available inputs.")
    active = data.get("scope") or data.get("investigation_version")
    for row in results:
        if not isinstance(row, dict):
            raise ValueError("each live result must be an object")
        row.setdefault("response_urls", [])
        row.setdefault("scripts", [])
        explicit_endpoints = "endpoints" in row
        row.setdefault("endpoints", [])
        allowed = {"cases", "endpoints", "response_urls", "attack_path", "observation", "outcome", "scripts"}
        if active and row.get("outcome") == "unresolved" and (
                data.get("case_reconciliation") or "disposition" in row or "next_step" in row):
            from live_risk import check_disposition
            check_disposition(row)
            allowed.update(("disposition", "next_step"))
            if "replay_status" in row:
                if row["replay_status"] not in ("pending", "not_performed", "unavailable"):
                    raise ValueError("only missing independent checks can have an explicit replay_status")
                allowed.add("replay_status")
        if active and row.get("method") == "browser":
            allowed.add("method")
        if active and "assessment" in row:
            allowed.add("assessment")
        if active and "replays" in row:
            from live_bundle import list_of_ids
            list_of_ids(row["replays"], "replays")
            allowed.add("replays")
        if set(row) != allowed:
            raise ValueError("unexpected or missing fields in live result")
        ids, used, responses, helpers = (row[key] for key in ("cases", "endpoints", "response_urls", "scripts"))
        if not all(isinstance(group, list) and all(isinstance(item, str) for item in group)
                   and len(group) == len(set(group)) for group in (ids, used, responses, helpers)):
            raise ValueError("cases, endpoints, response_urls and scripts must be lists of unique strings")
        if not ids or not set(ids) <= remaining:
            raise ValueError("result has duplicate or unknown case IDs")
        outcome = row["outcome"]
        if outcome not in ("reproduced", "contradicted", "unresolved"):
            raise ValueError("invalid live outcome")
        responses = row["response_urls"] = list(dict.fromkeys(map(public_url, responses)))
        if data.get("scope") and outcome != "unresolved":
            from live_contract import url_allowed
            if not all(url_allowed(data["scope"], url) for url in responses):
                raise ValueError("decisive response is outside the declared live scope")
        responders = list(dict.fromkeys(responding_endpoint(url, routes) for url in responses))
        if outcome != "unresolved" and not responders:
            raise ValueError("decisive observations require effective response URLs")
        if explicit_endpoints:
            claimed = {network_route(url) for url in used}
            observed = {network_route(url) for url in responders}
            if not observed <= claimed or (outcome != "unresolved" and claimed != observed):
                raise ValueError("response URLs must identify the endpoints credited with the observation")
            responders = list(dict.fromkeys(map(public_url, used)))
        row["endpoints"] = responders
        remaining.difference_update(ids)
        lines.extend(["", f"## {', '.join(map(prose, ids))} — {outcome}", "",
                      "Endpoints: " + (", ".join(map(prose, responders)) or "unmapped"), "",
                      "Observed response URLs: " + (", ".join(map(prose, responses)) or "none"), "",
                      f"Attack path: {prose(row['attack_path'])}", "", f"Observation: {prose(row['observation'])}"])
        for name in helpers:
            rel = Path(name)
            if rel.is_absolute() or rel.parts[:1] != ("helpers",):
                raise ValueError("helper paths must be relative to helpers/")
            attachments.add(rel)
            lines.append(f"- [{prose(name)}]({quote(rel.as_posix())})")
    if remaining:
        raise ValueError("missing results for " + ", ".join(sorted(remaining)))
    if active:
        from live_bundle import load_records, verify_reviews, collect_docx
        if not data.get("scope"):
            bundle = load_records(data, workspace.parent / "authority")
        if bundle is None:
            raise ValueError("publish scoped verification through live-engines.py finish")
        verify_reviews(data, results, bundle)
        if data.get("investigation_version"):
            from live_proof import reconcile
            reconcile(data, results, bundle)
            from live_gaps import close_gaps
            close_gaps(data, results, bundle)
            from live_related import discoveries
            bundle["related"] = discoveries(data, bundle)
        if host and not cancelled():
            collect_docx(data, bundle, host, cancelled=cancelled)
        data["limitations"] = [*data["limitations"], *bundle["limitations"], *(text for receipt in bundle["receipts"] for text in receipt["limitations"])]
    from live_bundle import publication_directory
    with publication_directory(root, out) as staged:
        for rel in attachments:
            helper = inside(workspace, workspace / rel)
            if not helper.is_file():
                raise ValueError("unreadable helper script")
            with helper.open("rb") as src:
                source = src.read(DEFAULT_ARTIFACT_LIMIT + 1)
            if len(source) > DEFAULT_ARTIFACT_LIMIT:
                raise ValueError("helper exceeds the attachment size limit; keep it in the probe workspace")
            if publication_content_error(source.decode("utf-8"), size_limit=None):
                raise ValueError("unsanitized helper script")
            dest = staged / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(source)
            dest.chmod(helper.stat().st_mode & 0o777)
        publication = {"schema_version": "2.0", "run": run, "sources": sources,
                       "results": results, "limitations": data["limitations"]}
        if data.get("investigation_version"):
            publication.update(application=data["application"], execution_kind="live-verification",
                               publication_status="complete", related_discoveries=bundle["related"])
        if data["cases"]:
            publication["investigation_version"] = data.get("investigation_version", 0)
        encoded = atomic_json(staged / "results.json", publication)
        if publication.get("related_discoveries"):
            from live_related import source_leads
            leads = source_leads(publication, hashlib.sha256(encoded).hexdigest())
            atomic_json(staged / "source-review-leads.json", leads)
            atomic_json(staged / "related-discoveries.json", bundle["related"])
            lines.extend(["", "## Related discoveries", "",
                          "[Runtime evidence](related-discoveries.json) · [Leads for fresh source review](source-review-leads.json)"])
            for item in bundle["related"]:
                lines.append(f"- {item['id']} · {prose(item['title'])} · {item['outcome']}")
        if bundle is not None:
            from live_bundle import stage_sidecars
            lines.extend(stage_sidecars(staged, data, bundle, results, prose))
            if data.get("investigation_version"):
                from live_proof import stage
                lines.extend(stage(staged, data, bundle))
            lines.extend(["", "Engine evidence: [receipts](engine-runs.json), [observations](observations.json), [reviews](engine-reviews.json), [case replays](case-replays.json), [metrics](metrics.json)."])
            lines.extend(["", *map(prose, data["limitations"])])
        (staged / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out / "report.md"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    start = sub.add_parser("prepare")
    start.add_argument("audit", type=Path, nargs="?")
    start.add_argument("advantage", type=Path, nargs="?")
    start.add_argument("--engine", choices=("direct", "artex", "antifox", "strix", "both"), default="direct")
    start.add_argument("--from-audit", action="store_true", help="Include confirmed findings and their source evidence")
    start.add_argument("--scope", type=Path)
    start.add_argument("--case", dest="case_id")
    sub.add_parser("finish").add_argument("run")
    sub.add_parser("cancel").add_argument("run")
    sub.add_parser("continue").add_argument("run")
    shell = sub.add_parser("shell")
    shell.add_argument("run")
    shell.add_argument("--cwd", required=True)
    shell.add_argument("--command", required=True)
    helper = sub.add_parser("replay")
    helper.add_argument("run")
    helper.add_argument("helper")
    options = parser.parse_args()
    try:
        if options.action == "prepare":
            print(json.dumps(prepare(ROOT, options.audit, options.advantage, engine=options.engine,
                                     scope_path=options.scope, case_id=options.case_id, from_audit=options.from_audit)))
        elif options.action == "finish":
            print(finish(ROOT, options.run))
        elif options.action == "shell":
            sys.exit(direct_action(ROOT, options.run, "shell", cwd=options.cwd, command=options.command))
        else:
            print(json.dumps(direct_action(ROOT, options.run, options.action, getattr(options, "helper", None))))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"[live-verification] {exc}\n")
