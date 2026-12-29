#!/usr/bin/env python3
"""Dev-time builder: MITRE CWE XML zip -> compact config/cwe-catalog.json."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

SOURCE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"


def _text(el) -> str:
    return " ".join("".join(el.itertext()).split()) if el is not None else ""


def build_catalog(xml_bytes: bytes, *, version: str, source_sha256: str) -> dict:
    root = ET.fromstring(xml_bytes)
    ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
    q = lambda t: ns + t  # noqa: E731

    view_members = {
        int(m.get("CWE_ID"))
        for v in root.iter(q("View")) if v.get("ID") == "1003"
        for m in v.iter(q("Has_Member"))
    }
    entries: dict[str, dict] = {}
    for w in root.iter(q("Weakness")):
        cid = int(w.get("ID"))
        rels = list(w.iter(q("Related_Weakness")))
        parents = sorted({int(r.get("CWE_ID")) for r in rels
                          if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000"})
        usage = w.find(f"{q('Mapping_Notes')}/{q('Usage')}")
        name, desc = w.get("Name"), _text(w.find(q("Description")))
        entries[str(cid)] = {
            "kind": "weakness", "name": name, "abstraction": w.get("Abstraction"),
            "status": w.get("Status"), "mapping_usage": _text(usage) or "Allowed",
            "in_view_1003": cid in view_members or any(r.get("View_ID") == "1003" for r in rels),
            "parents": parents, "children": [], "description": desc,
            "extended_description": _text(w.find(q("Extended_Description"))),
            "embedding_text": f"CWE-{cid} {name}: {desc}",
        }
    for cid, e in entries.items():
        for p in e["parents"]:
            if str(p) in entries:
                entries[str(p)]["children"].append(int(cid))
    for e in entries.values():
        e["children"].sort()
    for c in root.iter(q("Category")):
        usage = c.find(f"{q('Mapping_Notes')}/{q('Usage')}")
        entries[c.get("ID")] = {"kind": "category", "name": c.get("Name"),
                                "status": c.get("Status"), "mapping_usage": _text(usage) or "Allowed"}
    return {"schema": "vulnops.cwe-catalog.v1", "version": version, "source_url": SOURCE_URL,
            "source_sha256": source_sha256, "entries": entries}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("zip_path", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    raw = a.zip_path.read_bytes()
    with zipfile.ZipFile(a.zip_path) as z:
        names = [n for n in z.namelist() if n.endswith(".xml")]
        if len(names) != 1:
            sys.exit(f"expected exactly one XML member, found {names}")
        xml = z.read(names[0])
    version = ET.fromstring(xml).get("Version")
    cat = build_catalog(xml, version=version, source_sha256=hashlib.sha256(raw).hexdigest())
    a.out.write_text(json.dumps(cat, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
