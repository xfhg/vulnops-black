"""Loader for the pinned CWE catalog (config/cwe-catalog.json)."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "config" / "cwe-catalog.json"


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.version: str = data["version"]
        self._entries: dict = data["entries"]

    def get(self, cwe_id: int) -> dict | None:
        return self._entries.get(str(cwe_id))

    def is_view_1003_or_descendant(self, cwe_id: int) -> bool:
        seen: set[int] = set()
        stack = [cwe_id]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            e = self.get(cur)
            if not e:
                continue
            if e.get("in_view_1003"):
                return True
            stack.extend(e.get("parents", []))
        return False


@lru_cache(maxsize=None)
def _load(path: Path) -> Catalog:
    return Catalog(json.loads(path.read_text(encoding="utf-8")))


def load_catalog(path: Path | None = None) -> Catalog:
    return _load(Path(path) if path else DEFAULT_PATH)


SECRET_CWE = 798
_BAD_STATUS = {"Deprecated", "Obsolete"}
_BAD_USAGE = {"Discouraged", "Prohibited"}


def model_cwe_problem(catalog: Catalog, cwe_id: int) -> str | None:
    """Why a model may not propose this CWE, or None when it may."""
    e = catalog.get(cwe_id)
    if e is None:
        return "unknown CWE"
    if e.get("kind") != "weakness":
        return f"is a {e.get('kind')}, not a weakness"
    if e.get("status") in _BAD_STATUS:
        return f"status {e.get('status')} not allowed"
    if e.get("mapping_usage") in _BAD_USAGE:
        return f"mapping usage {e.get('mapping_usage')} not allowed"
    if not catalog.is_view_1003_or_descendant(cwe_id):
        return "is outside CWE view 1003"
    return None


def _references(finding: dict) -> set[str]:
    """Only reuse exact citations the proof already binds, including actual root lines."""
    from dossier_contract import dossier_evidence_groups
    refs = {ref for _, group, _ in dossier_evidence_groups(finding)
            for ref in group or [] if isinstance(ref, str)}
    refs.update((finding.get("verification") or {}).get("source_validation_refs") or [])
    refs.update(row["artifact_ref"] for row in finding.get("source_refs", [])
                if isinstance(row.get("artifact_ref"), str))
    for group in ("root_causes", "trace"):
        refs.update(f"{row['file']}:{row['line']}" for row in finding.get(group, [])
                    if row.get("file") and row.get("line"))
    return refs


def validate_cwe_relations(finding: dict, catalog: Catalog, *, stage: str,
                           advisory_cwes: list[int] | None = None) -> list[str]:
    """Validate a proposed or final mapping against the effective finding."""
    fid = finding.get("id", "?")
    rels = finding.get("cwe_relations")
    errs: list[str] = []

    def err(msg: str) -> None:
        errs.append(f"{fid} {msg}")

    if not isinstance(rels, list) or not rels:
        return [f"{fid} cwe_relations required"]
    closure = _references(finding)
    # PR #3 may cite the chain's shared root. Other citations must belong to this step.
    roots = {f"{cause['file']}:{cause['line']}" for cause in finding.get("root_causes", [])}
    steps = {step["primitive_id"]: set(step["evidence_refs"]) | roots for step in finding.get("primitive_steps", [])
             if "evidence_refs" in step}
    for r in rels:
        cid, role, review, src = r.get("cwe_id"), r.get("role"), r.get("review"), r.get("source")
        tag = f"CWE-{cid}" if cid is not None else "CWE-null"
        if (role == "step") != (r.get("primitive_id") is not None):
            err(f"{tag} primitive_id must be set if and only if role is step")
        if (cid is None) != (review == "no_precise_cwe"):
            err(f"{tag} cwe_id null if and only if review is no_precise_cwe")
        if r.get("corrected_from") is not None and review != "corrected":
            err(f"{tag} corrected_from set only when review is corrected")
        for ref in r.get("evidence_refs") or []:
            if ref not in steps.get(r.get("primitive_id"), closure):
                err(f"{tag} evidence_ref {ref} is not root_causes/trace source or declared finding evidence")
        if src == "model" and cid is not None and not r.get("evidence_refs"):
            err(f"{tag} model relation requires evidence_refs")
        if stage == "synthesis" and review not in ("proposed", "no_precise_cwe"):
            err(f"{tag} review {review} not allowed at synthesis stage")
        if stage == "final" and review == "proposed":
            err(f"{tag} review proposed not allowed at final stage")
        if r.get("catalog_version") != catalog.version:
            err(f"{tag} catalog_version {r.get('catalog_version')} != {catalog.version}")
        if cid is None:
            continue
        e = catalog.get(cid)
        if e is None:
            err(f"{tag} unknown CWE")
        elif src == "model" and (problem := model_cwe_problem(catalog, cid)):
            err(f"{tag} {problem}")

    kind = finding.get("finding_kind")
    sig = [(r.get("role"), r.get("source")) for r in rels]
    if kind == "code":
        if sig != [("primary", "model")]:
            err("code finding requires exactly one primary model relation")
    elif kind == "secret":
        if sig != [("primary", "secret_table")] or rels[0].get("cwe_id") != SECRET_CWE:
            err(f"secret finding requires exactly one primary secret_table relation with CWE-{SECRET_CWE}")
    elif kind == "chain":
        want = [s.get("primitive_id") for s in finding.get("primitive_steps", [])]
        got = [r.get("primitive_id") for r in rels]
        if any(pair != ("step", "model") for pair in sig):
            err("chain finding allows only step model relations")
        if got != want:
            err(f"chain relations must follow primitive order {want}, got {got}")
    elif kind == "dependency":
        if any(x != ("advisory", "advisory") for x in sig) and not (
                len(rels) == 1 and rels[0].get("review") == "no_precise_cwe"
                and sig[0][1] == "advisory"):
            err("dependency relations must be advisory-sourced")
        elif advisory_cwes is not None:
            if advisory_cwes:
                if sorted(r.get("cwe_id") for r in rels if r.get("cwe_id") is not None) != sorted(advisory_cwes) \
                        or len(rels) != len(advisory_cwes):
                    err(f"dependency relations {[r.get('cwe_id') for r in rels]} must match advisory CWEs {sorted(advisory_cwes)}")
            elif len(rels) != 1 or rels[0].get("cwe_id") is not None:
                err("dependency without advisory CWEs requires a single no_precise_cwe relation")
    return errs


def apply_cwe_reviews(finding: dict, reviews: list[dict] | None, catalog: Catalog) -> dict:
    """Return the finding with independent CWE reviews applied; ValueError (with finding id) on problems."""
    fid = finding.get("id", "?")
    if "cwe_relations" not in finding:
        if reviews:
            raise ValueError(f"{fid} orphan cwe reviews for a finding without cwe_relations")
        return finding
    pending = {}
    for rv in reviews or []:
        key = (rv.get("role"), rv.get("primitive_id"))
        if key in pending:
            raise ValueError(f"{fid} duplicate cwe review for {key}")
        pending[key] = rv
    if finding["finding_kind"] == "chain" and list(pending) != [
            ("step", row["primitive_id"]) for row in finding["primitive_steps"]]:
        raise ValueError(f"{fid} missing cwe review or incorrect primitive order")
    out = []
    for r in finding["cwe_relations"]:
        r = dict(r)
        if r.get("source") in ("advisory", "secret_table"):
            rv = pending.pop((r.get("role"), r.get("primitive_id")), None)
            if rv is not None and (rv.get("outcome") != "confirmed" or rv.get("cwe_id") != r.get("cwe_id")):
                raise ValueError(f"{fid} {r.get('source')} CWE-{r.get('cwe_id')} accepts only a confirmed no-op review")
            if r.get("review") == "proposed":
                r["review"] = "confirmed"
        else:
            rv = pending.pop((r.get("role"), r.get("primitive_id")), None)
            if rv is None:
                raise ValueError(f"{fid} missing cwe review for {(r.get('role'), r.get('primitive_id'))}")
            outcome, new, old = rv.get("outcome"), rv.get("cwe_id"), r.get("cwe_id")
            if outcome == "confirmed" and (new is None or new != old):
                raise ValueError(f"{fid} confirmed cwe review must keep CWE-{old}")
            if outcome == "corrected":
                if new is None or new == old:
                    raise ValueError(f"{fid} corrected cwe review needs a different non-null CWE")
                r["corrected_from"] = old
            if outcome == "no_precise_cwe":
                if new is not None:
                    raise ValueError(f"{fid} no_precise_cwe review must have null cwe_id")
                r["corrected_from"] = None
            if outcome not in ("confirmed", "corrected", "no_precise_cwe"):
                raise ValueError(f"{fid} unknown cwe review outcome {outcome}")
            r["cwe_id"], r["review"], r["rationale"] = new, outcome, rv["reason"]
            if rv.get("evidence_refs"):
                r["evidence_refs"] = rv["evidence_refs"]
        out.append(r)
    if pending:
        raise ValueError(f"{fid} orphan cwe reviews {sorted(pending, key=str)}")
    result = {**finding, "cwe_relations": out}
    errs = validate_cwe_relations(result, catalog, stage="final")
    if errs:
        raise ValueError("; ".join(errs))
    return result


def _omit(draft: dict, key: str) -> None:
    import sys
    draft.pop(key, None)
    # Never echo model text, source, or scanner records in diagnostics.
    print(f"[CWE] {key} unavailable. Core evidence checks still apply.", file=sys.stderr)


def prepare_draft(draft: dict, *, review: bool = False) -> None:
    """Drop only malformed optional input before admitting a new worker draft."""
    from artifact_policy import publication_content_error
    from dossier_contract import validate_publication_schema
    if not isinstance(draft, dict):
        return
    key, definition = ("cwe_reviews", "cweReviews") if review else ("cwe_relations", "cweRelations")
    if key in draft:
        unsafe = publication_content_error(draft)
        if unsafe:
            raise ValueError(unsafe)
        try:
            validate_publication_schema(draft[key], "synthesis-findings.schema.json", definition)
        except ValueError:
            _omit(draft, key)
    if review and isinstance(draft.get("corrected_finding"), dict):
        prepare_draft(draft["corrected_finding"])


def advisory_ids(scan: Path, finding: dict) -> list[int]:
    """Bind the advisory to the affected package and installed version, never just the ID."""
    from report_bundle import document
    dep = finding["dependency"]
    rows = document(scan, "tool-collection/sca-advisories.json")["advisories"]
    matches = [a for a in rows if (a["advisory_id"], a["package"], a["version"]) ==
               (dep["advisory_id"], dep["package"], dep["installed_version"])]
    if len(matches) != 1:
        raise ValueError("ambiguous or missing advisory")
    row = matches[0]
    for ref in finding.get("source_refs", []):
        if ref["kind"] == "sca" and (ref["source_id"] != row["id"] or
                ref["artifact_ref"].replace("#", ":", 1) != "tool-collection/sca-advisories.json:" + row["id"]):
            raise ValueError("the advisory belongs to a different source occurrence")
    ids = row.get("cwe_ids")
    if not isinstance(ids, list) or not ids or any(type(i) is not int or i < 1 for i in ids) or len(set(ids)) != len(ids):
        raise ValueError("no usable advisory classification")
    return sorted(ids)


def prepare_finding(finding: dict, scan: Path) -> None:
    """Enrich new drafts only. Never infer new labels when reading old publications."""
    from artifact_policy import publication_content_error
    prepare_draft(finding)
    if not isinstance(finding, dict):
        return
    kind = finding.get("finding_kind")
    if kind not in ("dependency", "secret") or "cwe_relations" in finding:
        return
    try:
        ids = [SECRET_CWE] if kind == "secret" else advisory_ids(scan, finding)
        catalog = load_catalog()
        if not all(catalog.get(i) for i in ids):
            return
        finding["cwe_relations"] = [
            {"cwe_id": i, "role": "primary" if kind == "secret" else "advisory", "primitive_id": None,
             "source": "secret_table" if kind == "secret" else "advisory",
             "rationale": "Secret finding rule" if kind == "secret" else "Matching package advisory",
             "evidence_refs": [], "review": "proposed", "corrected_from": None, "catalog_version": catalog.version}
            for i in ids]
        if publication_content_error(finding):
            _omit(finding, "cwe_relations")
    except (OSError, ValueError, KeyError, TypeError):
        _omit(finding, "cwe_relations")


def project_cwe(finding: dict, result: dict, scan: Path, *, context: dict | None = None,
                candidate: dict | None = None, required: bool = False) -> dict:
    """Project reviewed labels onto the independently validated effective finding."""
    if "cwe_relations" not in finding:
        if required:
            raise ValueError("published CWE lacks a proposal")
        return finding
    from artifact_policy import publication_content_error
    from dossier_contract import validate_publication_schema
    from evidence_refs import source_file
    try:
        if finding.get("finding_kind") == "secret":
            secret = finding.get("secret") or {}
            if secret.get("redaction") != "<redacted>" or secret.get("validity") not in {"confirmed_format", "likely"}:
                raise ValueError("secret rule requires supported redacted evidence")
        catalog = load_catalog()
        validate_publication_schema(finding["cwe_relations"], "synthesis-findings.schema.json", "cweRelations")
        if candidate is not None and result.get("status") == "corrected":
            # A correction to the proof may re-cite evidence. Only the CWE review may change the proposed ID.
            def proposal(row):
                return [(r["role"], r["primitive_id"], r["source"], r["cwe_id"]) for r in row["cwe_relations"]]
            validate_publication_schema(candidate["cwe_relations"], "synthesis-findings.schema.json", "cweRelations")
            if proposal(candidate) != proposal(finding) or validate_cwe_relations(candidate, catalog, stage="synthesis"):
                raise ValueError("corrected dossier changed the original proposal")
        ids = advisory_ids(scan, finding) if finding["finding_kind"] == "dependency" else None
        errors = validate_cwe_relations(finding, catalog, stage="synthesis", advisory_cwes=ids)
        if errors:
            raise ValueError("unsupported CWE proposal")
        if "cwe_reviews" in result:
            validate_publication_schema(result["cwe_reviews"], "synthesis-findings.schema.json", "cweReviews")
        reviewed = apply_cwe_reviews(finding, result.get("cwe_reviews"), catalog)
        validate_publication_schema(reviewed["cwe_relations"], "synthesis-findings.schema.json", "cweRelations")
        if context and context.get("source_root", context.get("repo_path")):
            root = Path(context.get("source_root") or context["repo_path"])
            counts = {}
            for row in finding["cwe_relations"] + reviewed["cwe_relations"]:
                for ref in row["evidence_refs"]:
                    if re.fullmatch(r".+:[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*", ref):
                        source_file(root, context["repositories"], ref, counts)
        if publication_content_error(reviewed):
            raise ValueError("classification exceeds publication limits")
        return reviewed
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        if required:
            raise ValueError("published CWE lacks a valid matching review") from exc
        core = dict(finding)
        _omit(core, "cwe_relations")
        return core


# --- CLI for agents: look entries up without reading the whole catalog ---

_STOP = frozenset("a an and are as at be by for from in into is it its of on or that the this to with without "
                  "not no can does do when which".split())


def _words(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOP and len(w) > 1]


def _allowed_descendants(catalog: Catalog, cwe_id: int, limit: int = 12) -> list[int]:
    out, seen, queue = [], {cwe_id}, list(catalog.get(cwe_id).get("children", []))
    while queue and len(out) < limit:
        cid = queue.pop(0)
        if cid in seen or catalog.get(cid) is None:
            continue
        seen.add(cid)
        if model_cwe_problem(catalog, cid) is None:
            out.append(cid)
        queue.extend(catalog.get(cid).get("children", []))
    return out


def search(catalog: Catalog, query: str, limit: int = 15) -> list[tuple[int, float]]:
    """BM25 over name (weighted x2), description and extended description of CWEs a model may propose."""
    import math
    docs = {}
    for key, e in catalog.data["entries"].items():
        cid = int(key)
        if model_cwe_problem(catalog, cid) is None:
            docs[cid] = _words(" ".join([e.get("name", "")] * 2 + [e.get("description", ""), e.get("extended_description", "")]))
    if not docs:
        return []
    avg = sum(map(len, docs.values())) / len(docs)
    df: dict[str, int] = {}
    for words in docs.values():
        for w in set(words):
            df[w] = df.get(w, 0) + 1
    terms = set(_words(query))
    scores = []
    for cid, words in docs.items():
        s = 0.0
        for t in terms:
            tf = words.count(t)
            if tf:
                idf = math.log(1 + (len(docs) - df[t] + 0.5) / (df[t] + 0.5))
                s += idf * tf * 2.5 / (tf + 1.5 * (0.25 + 0.75 * len(words) / avg))
        if s > 0:
            scores.append((cid, s))
    return sorted(scores, key=lambda x: (-x[1], x[0]))[:limit]


def _first_sentence(text: str, cap: int = 160) -> str:
    s = text.split(". ")[0].rstrip(".")
    return s if len(s) <= cap else s[:cap - 1] + "…"


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Look up the pinned CWE catalog. Agents use this instead of reading the file.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="one entry in full").add_argument("cwe_id", type=int)
    s = sub.add_parser("search", help="CWEs a model may propose, ranked by keyword match")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=15)
    sub.add_parser("check", help="may a model propose this CWE?").add_argument("cwe_id", type=int)
    args = ap.parse_args(argv)
    cat = load_catalog()
    print(f"catalog_version: {cat.version}")
    if args.cmd == "search":
        hits = search(cat, args.query, args.limit)
        for cid, _ in hits:
            e = cat.get(cid)
            print(f"CWE-{cid} [{e.get('abstraction')}] {e.get('name')} — {_first_sentence(e.get('description', ''))}")
        if not hits:
            print("no match; try other root-cause words, or use review no_precise_cwe")
        return 0
    e = cat.get(args.cwe_id)
    if e is None:
        print(f"CWE-{args.cwe_id}: unknown CWE")
        return 1
    problem = model_cwe_problem(cat, args.cwe_id)
    if args.cmd == "show":
        print(f"CWE-{args.cwe_id} {e.get('name')}")
        print(f"abstraction: {e.get('abstraction')} | status: {e.get('status')} | mapping usage: {e.get('mapping_usage')}")
        print(f"parents: {e.get('parents', [])} | children: {e.get('children', [])}")
        print(f"description: {e.get('description', '')}")
        if e.get("extended_description"):
            print(f"extended: {e['extended_description']}")
    print(f"model may propose: {'yes' if problem is None else 'no, ' + problem}")
    if problem and (alts := _allowed_descendants(cat, args.cwe_id)):
        print("allowed more specific CWEs: " + ", ".join(f"CWE-{c} {cat.get(c).get('name')}" for c in alts))
    return 0 if args.cmd == "show" or problem is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
