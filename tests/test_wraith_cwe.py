import importlib.util, json, subprocess, sys, zipfile
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("normalize_wraith", ROOT / "scripts/normalize-wraith.py")
nw = importlib.util.module_from_spec(spec); spec.loader.exec_module(nw)
osv_cwe_ids = nw.osv_cwe_ids

def make_cache(tmp_path):
    root = tmp_path / "cache"; d = root / "osv-scalibr" / "PyPI"; d.mkdir(parents=True)
    with zipfile.ZipFile(d / "all.zip", "w") as z:
        z.writestr("GHSA-x.json", json.dumps({"id": "GHSA-x", "database_specific": {"cwe_ids": ["CWE-89", "CWE-20", "bogus", "CWE-0"]}}))
        z.writestr("PYSEC-1.json", json.dumps({"id": "PYSEC-1", "aliases": ["GHSA-x"]}))
        z.writestr("PYSEC-2.json", json.dumps({"id": "PYSEC-2"}))
    return root

def test_lookup_uses_alias_and_tolerates_missing(tmp_path):
    root = make_cache(tmp_path)
    assert osv_cwe_ids(root, "PyPI", "GHSA-x") == [20, 89]
    assert osv_cwe_ids(root, "PyPI", "PYSEC-1") == [20, 89]
    assert osv_cwe_ids(root, "PyPI", "PYSEC-2") == []
    assert osv_cwe_ids(root, "PyPI", "NOPE") is None
    assert osv_cwe_ids(tmp_path / "absent", "PyPI", "GHSA-x") is None

@pytest.mark.parametrize("with_cache", [True, False])
def test_normalized_output_carries_cwe_ids_and_validates(tmp_path, with_cache):
    from dossier_contract import validate_publication_schema
    root = make_cache(tmp_path); repo = tmp_path / "repo"; repo.mkdir(); (repo / "req.txt").write_text("x")
    env = {"package_count": 1, "vulnerability_count": 1, "results": [{"Package": "p", "Version": "1", "Ecosystem": "PyPI", "FoundVulnerabilities": [{"ID": "PYSEC-1", "Severity": "high"}]}]}
    out = tmp_path / "o.json"
    cmd = [sys.executable, str(ROOT / "scripts/normalize-wraith.py"), "--repo", str(repo), "--lockfile", str(repo / "req.txt"), "--ecosystem", "PyPI", "--database-snapshot", "s", "--database-sha256", "0" * 64, "--scanner-exit-status", "1", "--output", str(out), "--receipt", str(tmp_path / "r.json")]
    if with_cache: cmd += ["--osv-cache", str(root)]
    subprocess.run(cmd, input=json.dumps(env), text=True, check=True)
    doc = json.loads(out.read_text())
    validate_publication_schema(doc, "sca-advisories.schema.json")
    adv = doc["advisories"][0]
    assert (adv.get("cwe_ids") == [20, 89]) if with_cache else ("cwe_ids" not in adv)

def test_hostile_records_never_crash(tmp_path):
    root = tmp_path / "h"; d = root / "osv-scalibr" / "PyPI"; d.mkdir(parents=True)
    with zipfile.ZipFile(d / "all.zip", "w") as z:
        z.writestr("A.json", json.dumps({"database_specific": "str", "aliases": ["G"]}))
        z.writestr("B.json", json.dumps({"database_specific": {"cwe_ids": 5}}))
        z.writestr("C.json", json.dumps({"aliases": 5}))
        z.writestr("D.json", "[" * 100000)
        z.writestr("E.json", json.dumps({"id": "E"}))
        z.writestr("G.json", json.dumps({"database_specific": {"cwe_ids": ["CWE-79"]}}))
    zp = d / "all.zip"; raw = bytearray(zp.read_bytes()); i = raw.index(b'{"id": "E"}'); raw[i:i + 4] = b"\xff\xff\xff\xff"; zp.write_bytes(raw)
    assert osv_cwe_ids(root, "PyPI", "A") == [79]
    for k in "BDE": assert osv_cwe_ids(root, "PyPI", k) is None
    assert osv_cwe_ids(root, "PyPI", "C") == []


@pytest.mark.parametrize("count", [31, 32, 33])
def test_cache_does_not_truncate_advisory_ids(tmp_path, count):
    archive = tmp_path / "osv-scalibr/PyPI/all.zip"
    archive.parent.mkdir(parents=True)
    ids = list(range(1, count + 1))
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("P.json", json.dumps({"id": "P", "database_specific": {"cwe_ids":
            [f"CWE-{i}" for i in reversed(ids)] + ["CWE-1"]}}))
    values = osv_cwe_ids(tmp_path, "PyPI", "P")
    assert values == ids
    from dossier_contract import validate_publication_schema
    validate_publication_schema({"schema_version": "2.0", "tool": "wraith", "packages_scanned": 1,
        "advisory_count": 1, "advisories": [{"id": "SCA-1234567890abcdef", "advisory_id": "P", "cwe_ids": values,
        "package": "fixture", "version": "1", "ecosystem": "PyPI", "severity": "high", "summary": "fixture",
        "references": [], "source_lockfile": "req.txt"}]}, "sca-advisories.schema.json")
