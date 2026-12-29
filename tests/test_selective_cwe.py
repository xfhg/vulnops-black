"""Cross-check the optional mapping at the publication and live intake boundaries."""
import hashlib
import json
from unittest.mock import patch

import pytest

import test_report_dossiers as reports
from test_cwe_relations import rel
from test_live_verification import live
from test_verification_cwe import rv
from cwe_catalog import load_catalog, prepare_draft, prepare_finding, project_cwe
from dossier_contract import dossier_hash, FINAL_FIELDS
from live_intake import review_context
from report_bundle import read_publication

MARKER = "CLASSIFICATION_ONLY"
REPORT = "report/security-report.json"
FINAL = "final-verification/findings.json"
SOURCE = "synthesis/findings.json"


def proposal(cwe=639, **kwargs):
    return rel(cwe, catalog_version=load_catalog().version, **kwargs)


@pytest.fixture
def audit():
    fixture = reports.ReportDossiers()
    fixture.setUp()
    try:
        yield fixture
    finally:
        fixture.doCleanups()


def publish(audit, outcome="confirmed", cwe=639, *, environment=False):
    if environment:
        audit.finding.update(status="needs_environment", verdict="needs_environment")
        audit.finding["verification"]["level"] = "environment_required"
        audit.finding["impact_limits"] = ["The configured deployment binding is still required to establish exposure."]
    core = {k: v for k, v in audit.finding.items() if k not in FINAL_FIELDS}
    candidate = dict(core, cwe_relations=[proposal()])
    audit.save(SOURCE, {"schema_version": "2.0", "run_id": "synthetic", "findings": [candidate]})
    review = {"cwe_reviews": [dict(rv(outcome=outcome, cwe=cwe), reason=MARKER)]} if outcome else {}
    projected = project_cwe(candidate, review, audit.scan, context=audit.context, required=bool(outcome))
    assert dossier_hash(projected) == hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":"),
                                                               ensure_ascii=False).encode()).hexdigest()
    audit.finding.update(projected)
    save = audit.save
    def add_review(ref, obj):
        if ref == audit.finding["independent_verification_ref"]:
            obj.update(review)
        save(ref, obj)
    with patch.object(audit, "save", add_review):
        result = audit.render()
    assert result.returncode == 0, result.stderr
    return read_publication(audit.scan, validate_evidence=True)


@pytest.mark.parametrize("outcome,cwe", [("confirmed", 639), ("corrected", 89), ("no_precise_cwe", None), (None, None)])
@pytest.mark.parametrize("environment", [True, False])
def test_optional_labels_never_change_live_selection_or_review_facts(audit, outcome, cwe, environment):
    publication = publish(audit, outcome, cwe, environment=environment)
    original = {p: p.read_bytes() for p in audit.scan.rglob("*") if p.is_file()}
    finding = publication["final"]["findings"][0]
    if outcome:
        label, = finding["cwe_relations"]
        assert (label["review"], label["cwe_id"]) == (outcome, cwe)
        if outcome == "corrected":
            assert label["corrected_from"] == 639
    else:
        assert "cwe_relations" not in finding
    cases, _ = live.ordinary_cases(publication)
    assert [c["id"] for c in cases] == (["audit:F-001"] if environment else [])
    cases, _ = live.ordinary_cases(publication, from_audit=True)
    assert [c["id"] for c in cases] == ["audit:F-001"]
    plain = {k: v for k, v in finding.items() if k != "cwe_relations"}
    assert cases == live.ordinary_cases({**publication, "final": {"findings": [plain]}}, from_audit=True)[0]
    payload = json.dumps([cases, review_context(cases, publication, None)])
    assert MARKER not in payload and "cwe_" not in payload
    assert all(p.read_bytes() == data for p, data in original.items())


@pytest.mark.parametrize("change", ["label", "header", "severity", "review", "source", "markdown", "risk", "frozen"])
def test_published_changes_cannot_use_legacy_reader(audit, change):
    publish(audit)
    for path in (FINAL, REPORT):
        doc = json.loads((audit.scan / path).read_text())
        finding = doc["findings"][0]
        if change in {"label", "header"}:
            finding["cwe_relations"][0]["cwe_id"] = 89
            if change == "header":
                doc.pop("publication", None)
        elif change == "severity":
            finding["severity"] = "low"
        elif change == "risk":
            finding["accepted_risk"] = {"reason": MARKER}
        elif change == "frozen":
            finding["cwe_relations"][0]["frozen"] = True
        elif change == "markdown" and path == REPORT:
            md = audit.scan / "report/security-report.md"
            md.write_text(md.read_text().replace("CWE-639", "CWE-89"))
            doc["publication"]["markdown_sha256"] = hashlib.sha256(md.read_bytes()).hexdigest()
        audit.save(path, doc)
    if change == "review":
        ref = audit.finding["independent_verification_ref"]
        review = json.loads((audit.scan / ref).read_text())
        audit.save(ref, dict(review, model="foreign/reviewer"))
    if change == "source":
        (audit.scan / SOURCE).unlink()
    with pytest.raises(ValueError):
        read_publication(audit.scan)
    if change in {"risk", "frozen"}:
        assert read_publication(audit.scan, preview=True)["run_id"] == "synthetic"


def test_invalid_or_absent_label_preserves_core(audit):
    core = audit.finding
    review = {"cwe_reviews": [rv(cwe=639)]}
    for bad in ([proposal(999999)], [proposal(evidence_refs=["source.py:999999"])], None, ["wrong"]):
        draft = dict(core, cwe_relations=bad)
        prepare_draft(draft)
        assert project_cwe(draft, review, audit.scan, context=audit.context) == core
    draft = dict(core, cwe_relations=[proposal()])
    with patch("cwe_catalog.load_catalog", side_effect=FileNotFoundError):
        assert project_cwe(draft, review, audit.scan) == core
        with pytest.raises(ValueError):
            project_cwe(draft, review, audit.scan, required=True)
    assert project_cwe(draft, {}, audit.scan) == core
    bad_review = {"cwe_reviews": ["malformed"], "unknown": 1}
    prepare_draft(bad_review, review=True)
    assert bad_review == {"unknown": 1}


def test_deterministic_sources_require_exact_occurrences(audit):
    secret = dict(audit.finding, finding_kind="secret", secret={"redaction": "<redacted>", "validity": "likely"})
    prepare_finding(secret, audit.scan)
    assert project_cwe(secret, {}, audit.scan, required=True)["cwe_relations"][0]["cwe_id"] == 798
    dep = {"package": "fixture", "advisory_id": "GHSA-fixture", "installed_version": "1"}
    ref = {"kind": "sca", "source_id": "SCA-1", "artifact_ref": "tool-collection/sca-advisories.json:SCA-1"}
    package = dict(audit.finding, finding_kind="dependency", dependency=dep, source_refs=[ref])
    advisory = dict(id="SCA-1", package="fixture", advisory_id=dep["advisory_id"], version="1", cwe_ids=[20, 89])
    for rows in ([dict(advisory, id="SCA-2")], [dict(advisory, version="2")], [advisory, advisory], [dict(advisory, cwe_ids=[])], [advisory]):
        audit.save("tool-collection/sca-advisories.json", {"advisories": rows})
        draft = dict(package)
        prepare_finding(draft, audit.scan)
        result = project_cwe(draft, {}, audit.scan)
        assert [r["cwe_id"] for r in result.get("cwe_relations", [])] == ([20, 89] if rows == [advisory] else [])


@pytest.mark.parametrize("size", [63, 64, 65])
def test_whole_chain_or_no_annotation(audit, size):
    steps = [{"primitive_id": f"P-{i}", "evidence_refs": ["source.py:2"]} for i in range(size)]
    chain = dict(audit.finding, finding_kind="chain", primitive_steps=steps,
                 cwe_relations=[proposal(role="step", pid=s["primitive_id"]) for s in steps])
    reviews = [rv("step", s["primitive_id"], "confirmed", 639) for s in steps]
    assert len(project_cwe(chain, {"cwe_reviews": reviews}, audit.scan, required=True)["cwe_relations"]) == size
    for invalid in (reviews[:-1], list(reversed(reviews)), reviews + [reviews[0]],
                    [dict(reviews[0], evidence_refs=["source.py:1-2"]), *reviews[1:]]):
        assert "cwe_relations" not in project_cwe(chain, {"cwe_reviews": invalid}, audit.scan)


def test_real_finalizers_separate_a_dossier_correction_from_label_corrections(tmp_path):
    from test_investigation_closure import exercise_dossier_finalizers, ROOT
    from test_gap_dossier import module
    synthesis, final, corrected = exercise_dossier_finalizers(tmp_path, classify=True)
    assert "cwe_relations" not in synthesis["findings"][1]
    finding, = final["findings"]
    assert finding["impact"] == corrected["impact"]
    assert [r["corrected_from"] for r in finding["cwe_relations"]] == [639, 639]
    assert [r["cwe_id"] for r in finding["cwe_relations"]] == [89, 89]
    assert {row["id"] for row in final["non_promoted"]} == {"F-002", "F-003"}
    validator = module("validate-phase-v2")
    context = json.loads((tmp_path / "context.json").read_text())
    errors = []
    validator.validate_final_results(ROOT, tmp_path, tmp_path / "source", context, final, errors)
    assert not errors
    finding["cwe_relations"][0]["cwe_id"] = 20
    validator.validate_final_results(ROOT, tmp_path, tmp_path / "source", context, final, errors)
    assert errors


def test_core_correction_cannot_silently_change_a_proposal(audit):
    original = dict(audit.finding, cwe_relations=[proposal(639)])
    changed = dict(original, cwe_relations=[proposal(89)])
    review = {"status": "corrected", "cwe_reviews": [rv(cwe=89)]}
    assert "cwe_relations" not in project_cwe(changed, review, audit.scan, candidate=original)
    with pytest.raises(ValueError):
        project_cwe(changed, review, audit.scan, candidate=original, required=True)


@pytest.mark.parametrize("outcome,cwe", [("confirmed", 639), ("corrected", 89), ("no_precise_cwe", None), (None, None)])
def test_scoped_engine_inputs_never_include_weakness_metadata(audit, outcome, cwe, monkeypatch):
    import shutil
    from pathlib import Path
    from test_live_audit_handoff import AuditHandoff
    fixture = AuditHandoff()
    fixture.setUp()
    audit.addCleanup(fixture.doCleanups)
    monkeypatch.delenv("VULNOPS_APPLICATION_NAME", raising=False)
    audit.context["repo_name"] = "spectrometer"
    publish(audit, outcome, cwe)
    portable = fixture.root / "portable/synthetic"
    shutil.copytree(audit.scan, portable, ignore=shutil.ignore_patterns("run-manifest.json", "task-ledger.json", "context.json"))
    expected = None
    for engine in ("direct", "artex", "antifox", "strix", "both"):
        reply = live.prepare(fixture.root, audit_path=portable, engine=engine, from_audit=True)
        record = Path(reply["input"]).read_text()
        assert MARKER not in record and "cwe_" not in record and "cwe.mitre.org" not in record
        data = json.loads(record)
        assert [row["id"] for row in data["cases"]] == ["audit:F-001"]
        check = [data[k] for k in ("scope", "endpoints", "cases", "sources")]
        if expected is None:
            expected = check
        assert check == expected
