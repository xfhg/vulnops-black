"""Keep additional effects and distinct weaknesses outside the selected source-case count."""
from __future__ import annotations

from pathlib import Path

from live_contract import checked_json, checked_publication, digest
from live_coverage import check_session_evidence
from live_investigation import validate
from live_proof import measurements
from live_risk import service_risk


def discoveries(data, bundle):
    path = Path(data["workspace"]) / "related-discoveries.json"
    rows = checked_json(path) if path.exists() else []
    if not isinstance(rows, list):
        raise ValueError("related discoveries must be an array")
    record = bundle["history"]
    selected = {i["case"]: i for i in record["plan"]["investigations"]}
    merged = {}
    for row in rows:
        validate(row, "discovery")
        key = row["case"]
        if key not in selected or not (row["observations"] or row["replays"]):
            raise ValueError("a discovery requires an authorized origin and supporting evidence")
        if row["relationship"] == "unrelated" and row["replays"]:
            raise ValueError("unrelated leads must remain unexecuted")
        for location in row["source_locations"]:
            name = Path(location.split(":", 1)[0])
            if name.is_absolute() or ".." in name.parts or "\\" in location:
                raise ValueError("source locations must be relative")
        for oid in row["observations"]:
            if key not in bundle["owners"].get(oid, {}).get("cases", []):
                raise ValueError("discovery observation belongs to another assignment")
        identity = "LD-" + digest([data["run"], " ".join(row["effect"].casefold().split())])[:16]
        result = merged.setdefault(identity, {"id": identity, "title": row["title"], "effect": row["effect"],
                         "relationship": row["relationship"], "origins": [], "observations": [], "replays": [],
                         "source_locations": [], "response_urls": [], "outcome": "unresolved", "proof": None})
        if result["relationship"] != row["relationship"]:
            raise ValueError("inconsistent discovery relationship")
        origin = {"case": key, "reason": row["reason"]}
        if origin not in result["origins"]:
            result["origins"].append(origin)
        for field in ("observations", "source_locations"):
            result[field] = list(dict.fromkeys(result[field] + row[field]))
        for rid in row["replays"]:
            receipt = bundle["replays"].get(rid)
            if not receipt or receipt["result"]["outcome"] != "reproduced":
                raise ValueError("a related consequence needs its own successful replay")
            evidence, checks = measurements(record, receipt)
            if not evidence or not any(k == key for k, _ in checks):
                raise ValueError("missing origin measurements for related effect")
            matches = [r for r in evidence.get("related", []) if r["case"] == key and r["effect"] == row["effect"]]
            if len(matches) != 1:
                raise ValueError("related consequence was not independently measured")
            if record["plan"].get("version") == 2:
                from live_proof import observed_event
                witness = observed_event(record, selected[key], receipt, evidence)
                if (digest(matches[0]) not in witness.get("related", [])
                        or witness.get("authority") != matches[0]["authority"]):
                    raise ValueError("missing independent observation of the related consequence")
            if evidence["method"] == "browser" or selected[key]["environment"] == "browser":
                check_session_evidence(receipt, "browser", True)
            proof = {k: matches[0][k] for k in ("authority", "consequence", "impact")}
            if result["proof"] and result["proof"] != proof:
                raise ValueError("different consequences need distinct effect identities")
            if rid not in result["replays"]:
                result["replays"].append(rid)
            observed_urls = [witness["url"]] if record["plan"].get("version") == 2 else receipt["result"]["response_urls"]
            result["response_urls"] = list(dict.fromkeys(result["response_urls"] + observed_urls))
            result.update(outcome="reproduced", proof=proof, service_risk=service_risk(None, proof["impact"]))
    return list(merged.values())


def source_leads(report, report_sha256):
    leads = []
    app, run = report["application"], report["run"]
    for row in report["related_discoveries"]:
        fid = row["id"]
        leads.append({"id": "LL-" + digest({"run": run, "finding": fid})[:16], "live_run": run,
                      "finding_id": fid, "title": row["title"], "outcome": row["outcome"],
                      "claim": row["effect"] + " — " + row["relationship"] + ". " +
                               " ".join(o["case"] + " " + o["reason"] for o in row["origins"]),
                      "source_locations": row["source_locations"], "response_urls": row["response_urls"],
                      "candidate_urls": [], "observations": row["observations"],
                      "report_ref": f"scans/{app}/live-verifications/{run}/results.json",
                      "report_sha256": report_sha256, "requires_fresh_source_review": True})
    return checked_publication({"schema_version": "2.0", "application": app, "run": run, "leads": leads},
                               "live-source-leads.schema.json")
