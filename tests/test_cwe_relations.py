import copy
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from cwe_catalog import Catalog, validate_cwe_relations  # noqa: E402
from test_cwe_catalog import fixture_catalog  # noqa: E402
from test_dossiers import sample_finding  # noqa: E402


def make_catalog():
    data = copy.deepcopy(fixture_catalog().data)
    e = data["entries"]
    e["798"] = {**e["89"], "name": "Hard-coded Credentials", "parents": [], "children": []}
    e["798"]["in_view_1003"] = True
    e["99"] = {**e["89"], "mapping_usage": "Discouraged", "parents": [], "children": []}
    e["500"] = {"kind": "category", "name": "Cat", "status": "Draft", "mapping_usage": "Allowed"}
    return Catalog(data)


CAT = make_catalog()


def rel(cwe=89, role="primary", source="model", review="proposed", pid=None, **kw):
    r = {"cwe_id": cwe, "role": role, "primitive_id": pid, "source": source, "rationale": "because",
         "evidence_refs": ["source.py:2"], "review": review, "corrected_from": None,
         "catalog_version": CAT.version}
    r.update(kw)
    return r


def finding(rels, kind="code", steps=()):
    f = sample_finding()
    f["finding_kind"] = kind
    f["primitive_steps"] = [{"primitive_id": p} for p in steps]
    f["cwe_relations"] = rels
    return f


def check(f, stage="synthesis", adv=None):
    return validate_cwe_relations(f, CAT, stage=stage, advisory_cwes=adv)


def schema_errors(doc, name):
    spec = importlib.util.spec_from_file_location("vj", ROOT / "scripts/validate-json.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    schema = json.loads((ROOT / "schemas/v2" / name).read_text())
    return m.Validator(schema).collect(doc, schema)


def test_schema_accepts_finding_without_cwe_relations():
    f = sample_finding()
    assert "cwe_relations" not in f
    schema = json.loads((ROOT / "schemas/v2/synthesis-findings.schema.json").read_text())
    sub = {"$ref": "#/$defs/finding", "$defs": schema["$defs"]}
    spec = importlib.util.spec_from_file_location("vj", ROOT / "scripts/validate-json.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.Validator(sub).collect(f, sub) == []
    f["cwe_relations"] = [rel()]
    assert m.Validator(sub).collect(f, sub) == []
    f["cwe_relations"] = [rel(cwe="CWE-89")]
    assert m.Validator(sub).collect(f, sub)
    f["cwe_relations"] = []
    assert m.Validator(sub).collect(f, sub)


def test_code_requires_single_model_primary():
    assert check(finding([rel()])) == []
    assert check(finding([rel(), rel()]))
    assert check(finding([rel(role="advisory", source="advisory")]))
    assert check(finding([rel(source="secret_table")]))


def test_rejects_category_deprecated_and_discouraged():
    for cid in (500, 1, 99):
        out = check(finding([rel(cwe=cid)]))
        assert out and all("F-001" in d and str(cid) in d for d in out), (cid, out)
    out = check(finding([rel(cwe=9999)]))
    assert out and "unknown" in out[0] and "F-001" in out[0] and "9999" in out[0]


def test_model_child_outside_1003_allowed_when_descendant():
    assert check(finding([rel(cwe=564)])) == []
    assert check(finding([rel(cwe=707)]))  # outside view 1003


def test_chain_requires_one_step_relation_per_primitive_in_order():
    ok = [rel(role="step", pid="P1"), rel(role="step", pid="P2")]
    assert check(finding(ok, "chain", ["P1", "P2"])) == []
    for rels, steps, pid in [
        (list(reversed(ok)), ["P1", "P2"], "P2"),
        ([ok[0], ok[0]], ["P1", "P2"], "P1"),
        ([ok[0]], ["P1", "P2"], "P2"),
    ]:
        out = check(finding(rels, "chain", steps))
        assert out and any(pid in d for d in out)


def test_dependency_matches_advisory_cwes():
    a = lambda c: rel(cwe=c, role="advisory", source="advisory")  # noqa: E731
    assert check(finding([a(89), a(564)], "dependency"), adv=[564, 89]) == []
    assert check(finding([a(89)], "dependency"), adv=[89, 564])
    assert check(finding([a(89)], "dependency"), adv=[564])
    assert check(finding([a(89)], "dependency"), adv=[])
    none = rel(cwe=None, role="advisory", source="advisory", review="no_precise_cwe", evidence_refs=[])
    assert check(finding([none], "dependency"), adv=[]) == []
    assert check(finding([none], "dependency"), adv=[89])
    assert check(finding([a(89)], "dependency"), adv=None) == []
    assert check(finding([rel()], "dependency"), adv=None)  # model source not allowed


def test_secret_requires_798():
    s = lambda c: rel(cwe=c, source="secret_table", evidence_refs=[])  # noqa: E731
    assert check(finding([s(798)], "secret")) == []
    assert check(finding([s(89)], "secret"))
    assert check(finding([rel(cwe=798)], "secret"))


def test_stage_review_values():
    assert check(finding([rel(review="confirmed")]), "synthesis")
    assert check(finding([rel(review="corrected", corrected_from=89)]), "synthesis")
    assert check(finding([rel(review="proposed")]), "final")
    assert check(finding([rel(review="confirmed")]), "final") == []
    assert check(finding([rel(review="corrected", corrected_from=564)]), "final") == []
    assert check(finding([rel(review="confirmed", corrected_from=1)]), "final")
    npc = rel(cwe=None, review="no_precise_cwe", evidence_refs=[])
    assert check(finding([npc]), "synthesis") == []
    assert check(finding([rel(cwe=None)]), "synthesis")


def test_primitive_id_iff_step_and_evidence_required():
    assert check(finding([rel(pid="P1")]))
    assert check(finding([rel(evidence_refs=[])]))


def test_catalog_version_must_match():
    out = check(finding([rel(catalog_version="0.0")]))
    assert out and "F-001" in out[0] and "catalog_version" in out[0]


def test_corrected_from_requires_corrected_review_but_may_be_null():
    assert check(finding([rel(89, review="corrected")]), "final") == []
    assert check(finding([rel(89, review="corrected", corrected_from=564)]), "final") == []
    assert check(finding([rel(89, review="confirmed", corrected_from=564)]), "final")


def test_evidence_refs_must_be_closed_over_finding_evidence():
    ok = (["source.py:2"], ["source.py:1-2"], ["sast/verified-findings.json:C-001"])
    for refs in ok:
        assert check(finding([rel(evidence_refs=refs)])) == [], refs
    for refs in (["source.py:999999"], ["other.py:2"], ["invented.json:X-1"], ["source.py"]):
        errs = check(finding([rel(evidence_refs=refs)]))
        assert any("evidence_ref" in e for e in errs), refs
