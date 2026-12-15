"""Prepare immutable inputs for engine-backed live work."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
from urllib.parse import urlsplit
import re

from advantage_contract import component, inside
from live_contract import ROOT, atomic_json, config, load_scope, scope_endpoints, selected_engines
from dossier_contract import validate_publication_schema
from report_bundle import document


def assert_idle(root):
    session = os.environ.get("VULNOPS_LAUNCHER_SESSION_ID")
    pointer = Path(os.environ.get("VULNOPS_AUDIT_CONTEXT", root / ".harness/audit-context.json"))
    if session and pointer.is_file() and document(pointer.parent, pointer.name).get("launcher_session_id") == session:
        raise ValueError("finish or close this session's ordinary audit before live testing")


def target_config(root, *, require_source=True):
    target = (root / "target").resolve(strict=require_source)
    value = document(root, "context/target.json")
    validate_publication_schema(value, "live-target.schema.json")
    for i, endpoint in enumerate(value["endpoints"]):
        parts = urlsplit(endpoint["url"])
        if (not parts.scheme or parts.scheme == "file" or not parts.hostname or parts.port == 0
                or parts.username is not None or re.search(r"[\s\\\x00-\x1f\x7f]", endpoint["url"])):
            raise ValueError(f"context/target.json endpoints[{i}].url must be a network URL without credentials")
        if "repo" in endpoint:
            repo = Path(endpoint["repo"])
            location = (target / repo).resolve()
            if repo.is_absolute() or ".." in repo.parts or not location.is_relative_to(target) or not location.is_dir():
                raise ValueError(f"context/target.json endpoints[{i}].repo must be an existing directory within target/")
    return value


def declared_endpoints(root, *, require_source=True):
    return target_config(root, require_source=require_source)["endpoints"]


def inventory(root, *, optional=False):
    args = [sys.executable, str(ROOT / "scripts/target-inventory.py"), str(root / "target")]
    if os.environ.get("VULNOPS_APPLICATION_NAME"):
        args += ["--application-name", os.environ["VULNOPS_APPLICATION_NAME"]]
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode:
        if optional:
            return None
        raise ValueError(result.stderr.strip() or "target inventory failed")
    return json.loads(result.stdout)


def input_record(root, mode, engine, scope_path, declared, *, target=None, application=None, sources=None, cases=None, source_root=None, limitations=None):
    root = Path(root).resolve()
    assert_idle(root)
    settings = config(root)
    engine = engine or settings["default_engine"]
    if not selected_engines(engine) and mode != "verify":
        raise ValueError("discovery requires artex, antifox, decepticon, or both")
    scope = load_scope(root, scope_path, target=target, application=application)
    if application is not None and application != scope["application"]:
        raise ValueError("LiveScope.application differs from the selected source application: " + application)
    app = component(application or scope["application"])
    admitted, unexecuted = scope_endpoints(scope, declared)
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:12]
    area = "live-verification" if mode == "verify" else "live-assessment"
    output_area = "live-verifications" if mode == "verify" else "live-assessments"
    working = inside(root, root / "work" / area / run)
    output = inside(root, root / "scans" / app / output_area / run)
    for source in (sources or {}).values():
        if output.is_relative_to(Path(source)) or working.is_relative_to(Path(source)):
            raise ValueError("live output overlaps a completed publication")
    working.mkdir(parents=True, exist_ok=False)
    workspace = working / "probes"
    workspace.mkdir()
    data = {"schema_version": "2.0", "harness_root": str(root), "mode": mode, "engine": engine, "application": app,
            "run": run, "prepared_at": datetime.now(timezone.utc).isoformat(), "input": str(working / "input.json"),
            "workspace": str(workspace), "output": str(output), "scope": scope, "live_config": settings,
            "endpoints": admitted, "unexecuted_leads": unexecuted, "target": str(root / "target"),
            "source_root": source_root, "sources": sources or {}, "cases": cases or [], "limitations": limitations or []}
    atomic_json(working / "input.json", data)
    return data


def prepared_reply(data):
    return {"run": data["run"], "input": data["input"], "workspace": data["workspace"], "output": data["output"],
            "mode": data["mode"], "engine": data["engine"], "scoped": True, "case_count": len(data["cases"]), "sources": list(data["sources"].values())}
