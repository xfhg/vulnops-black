import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwe_catalog import Catalog, load_catalog  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_cwe_catalog", ROOT / "scripts" / "build-cwe-catalog.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
build_catalog = _mod.build_catalog

FIXTURE = b"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="4.99" Date="2026-01-01">
<Weaknesses>
<Weakness ID="707" Name="Improper Neutralization" Abstraction="Class" Structure="Simple" Status="Incomplete">
<Description>Class weakness.</Description></Weakness>
<Weakness ID="89" Name="SQL Injection" Abstraction="Base" Structure="Simple" Status="Stable">
<Description>Builds <xhtml:b xmlns:xhtml="http://www.w3.org/1999/xhtml">SQL</xhtml:b>
  from input.</Description>
<Extended_Description>Extended   text.</Extended_Description>
<Related_Weaknesses>
<Related_Weakness Nature="ChildOf" CWE_ID="707" View_ID="1000" Ordinal="Primary"/>
<Related_Weakness Nature="ChildOf" CWE_ID="707" View_ID="1003"/>
</Related_Weaknesses>
<Mapping_Notes><Usage>Allowed</Usage></Mapping_Notes>
</Weakness>
<Weakness ID="564" Name="Hibernate SQLi" Abstraction="Variant" Structure="Simple" Status="Incomplete">
<Description>Variant.</Description>
<Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="89" View_ID="1000"/></Related_Weaknesses>
</Weakness>
<Weakness ID="1" Name="Old" Abstraction="Base" Structure="Simple" Status="Deprecated">
<Description>Gone.</Description></Weakness>
</Weaknesses>
<Categories>
<Category ID="1211" Name="Authorization Errors" Status="Draft">
<Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes></Category>
</Categories>
<Views>
<View ID="1003" Name="Simplified Mapping" Type="Graph" Status="Draft">
<Members><Has_Member CWE_ID="89" View_ID="1000"/></Members></View>
</Views>
</Weakness_Catalog>
"""


def fixture_catalog() -> Catalog:
    return Catalog(build_catalog(FIXTURE, version="4.99", source_sha256="a" * 64))


def test_build_catalog_extracts_entries():
    cat = build_catalog(FIXTURE, version="4.99", source_sha256="a" * 64)
    e = cat["entries"]["89"]
    assert e["kind"] == "weakness" and e["abstraction"] == "Base" and e["in_view_1003"] is True
    assert e["parents"] == [707] and e["children"] == [564]
    assert e["embedding_text"].startswith("CWE-89 ")
    assert e["description"] == "Builds SQL from input."
    assert e["extended_description"] == "Extended text."
    assert e["mapping_usage"] == "Allowed"
    assert cat["entries"]["1"]["status"] == "Deprecated"
    c = cat["entries"]["1211"]
    assert set(c) == {"kind", "name", "status", "mapping_usage"}
    assert c["kind"] == "category" and c["name"] and c["status"] and c["mapping_usage"] == "Prohibited"


def test_descendant_of_view_1003():
    c = fixture_catalog()
    assert c.is_view_1003_or_descendant(564) and c.is_view_1003_or_descendant(89)
    assert not c.is_view_1003_or_descendant(707)


def test_view_id_reference_counts_for_1003():
    xml = FIXTURE.replace(b'<Has_Member CWE_ID="89" View_ID="1000"/>', b"")
    c = Catalog(build_catalog(xml, version="4.99", source_sha256="a" * 64))
    assert c.get(89)["in_view_1003"] is True


def test_committed_catalog_is_well_formed():
    c = load_catalog()
    assert re.fullmatch(r"[0-9a-f]{64}", c.data["source_sha256"])
    assert c.get(89)["in_view_1003"] and c.get(798)["kind"] == "weakness"
    assert c.version == "5.0" and len(c.data["entries"]) == 984
    assert sum(model_cwe_problem(c, int(cid)) is None for cid in c.data["entries"]) == 562


# CLI the agents use instead of reading the whole catalog
from cwe_catalog import main as catalog_cli, model_cwe_problem, search  # noqa: E402


def test_model_cwe_problem_matches_validator_rules():
    cat = load_catalog()
    assert model_cwe_problem(cat, 639) is None
    assert "Discouraged" in model_cwe_problem(cat, 287)
    assert model_cwe_problem(cat, 99999) == "unknown CWE"


def test_cli_check_suggests_allowed_children(capsys):
    assert catalog_cli(["check", "287"]) == 1
    out = capsys.readouterr().out
    assert "model may propose: no, mapping usage Discouraged" in out
    assert "CWE-1390 Weak Authentication" in out
    assert catalog_cli(["check", "639"]) == 0


def test_cli_show_prints_one_entry(capsys):
    assert catalog_cli(["show", "639"]) == 0
    out = capsys.readouterr().out
    assert "CWE-639 Authorization Bypass Through User-Controlled Key" in out
    assert "children: [566]" in out and "catalog_version: " in out
    assert catalog_cli(["show", "99999"]) == 1


def test_search_ranks_allowed_root_cause_entries():
    cat = load_catalog()
    assert search(cat, "authorization user controlled key access another user record")[0][0] == 639
    assert search(cat, "pathname restricted directory traversal")[0][0] == 22
    assert search(cat, "sql command neutralization")[0][0] == 89
    assert all(model_cwe_problem(cat, cid) is None for cid, _ in search(cat, "authentication", 50))
    assert search(cat, "zzzz qqqq") == []
