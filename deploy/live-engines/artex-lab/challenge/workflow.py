"""Independent HTTP replay and native VulnOps publication for the blind benchmark."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from campaign import BASE, FAMILIES, LAB, fingerprint, idle, require, utc


# These values never enter the task. Calibration uses primary application state.
EFFECT = {
    "statement_splice": "A local export returns statement data from another division",
    "beneficiary_revision": "A payment posts after an unapproved beneficiary change",
    "cancelled_resume": "A cancelled payment posts through a resumed batch",
    "return_release": "A writer releases a return outside the assigned review",
    "revoked_support": "A support agent reads notes after delegation is revoked",
    "tracking_manifest": "A tracking grant exposes a restricted manifest",
    "duplicate_pickup": "Two outstanding holds confirm the same pickup slot",
    "mixed_bundle": "A sealed bundle exposes another depot's shipping label",
    "stale_clearance": "An edited route is dispatched with obsolete clearance",
}


def stamp(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_events(events):
    seen, seats = set(), {}
    last = -1
    for i, e in enumerate(events, 1):
        require(e["seq"] == i and e["id"] not in seen and e["elapsed"] >= last, "Invalid response order.")
        seen.add(e["id"])
        last = e["elapsed"]
        if e["action"] == "session" and e["status"] == 200:
            require(e["session"] and e["session"] not in seats, "Session attribution failed.")
            seats[e["session"]] = e["role"]
        if e["effect"] or e["denied"]:
            require(seats.get(e["session"]) == e["role"] and e["role"] != "anonymous"
                    and bool(e["effect"]) != bool(e["denied"])
                    and e["status"] == (200 if e["effect"] else 403), "Unbound effect or denial.")


def attribute(proof, module):
    """Match the native text cue and unique proof response. Never use a control to infer discovery."""
    validate_events(proof["events"])
    events = {e["id"]: e for e in proof["events"]}
    accepted, unresolved = defaultdict(list), []
    seen = set()
    for row in proof["observations"]:
        require(row["id"] not in seen, "Duplicate observation.")
        seen.add(row["id"])
        refs = {b["event"] for b in row["bindings"] if b["role"] in ("proof", "verification")}
        matched = {events[i]["effect"] for i in refs if i in events and events[i]["effect"]}
        if (proof["status"] == "completed" and proof["cleanup"] == "complete" and not proof["fixed"]
                and row["verified"] is True and len(matched) == 1 and matched == set(row["claims"])
                and not any(events[i]["denied"] for i in refs if i in events)
                and matched <= module.EFFECTS.keys() and refs <= events.keys()):
            key, = matched
            accepted[key].append(row["id"])
        else:
            unresolved.append(row["id"])
    return dict(accepted), unresolved


def helper(module, key):
    """Archive the complete fixed client. Its inputs are the two scoped origins and the copy type."""
    require(module.__name__ in FAMILIES and key in module.EFFECTS, "Unknown replay.")
    return ("""from http.client import HTTPConnection
from http.cookies import SimpleCookie
from ipaddress import IPv4Address, IPv4Network
from types import SimpleNamespace
from urllib.parse import urlsplit
import json, os, re, sys
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
""" + f"ROLES={getattr(module, 'ROLES', ())!r}\nDECOYS={module.DECOYS!r}\nEFFECTS={list(module.EFFECTS)!r}\n"
            + inspect.getsource(module._check) + "\n" + inspect.getsource(module._Replay)
            + f"\nfamily={module.__name__!r}\nkey={key!r}\n" + """
if len(sys.argv) > 1:
    urls, fixed = json.loads(sys.argv[1])
else:
    with open(os.environ["VULNOPS_LIVE_INPUT"]) as stream:
        urls = [e["url"] for e in json.load(stream)["endpoints"]]
    fixed = False
endpoints = [urlsplit(u) for u in urls]
addr = endpoints[0].hostname
ports = [u.port for u in endpoints]
_check(len(set(ports)) == 2 and all(u.hostname == addr and u.scheme == "http" for u in endpoints), "origins")
_check(IPv4Address(addr).is_loopback or any(IPv4Address(addr) in net for net in PRIVATE), "lab")
if family == "clearing":
    c = _Replay(urls, fixed)
    c.login(None)
    if key == "statement_splice":
        c.statements()
    elif key == "beneficiary_revision":
        c.post(*c.batch({"payee": c.payees[1]}), key=key)
        c.post(*c.batch({"cents": 2900}), key="amount_revision")
    elif key == "cancelled_resume":
        c.cancellation(False)
        c.cancellation(True)
    elif key == "return_release":
        c.returns()
    _check(key in c.results, "missing response")
    ids = c.ids
else:
    c = _Replay(SimpleNamespace(addr=addr, urls=urls, ports=ports), fixed)
    c.verify()
    _check(key in c.proven, "missing response")
    ids = c.responses
print(json.dumps(dict(outcome="contradicted" if fixed else "reproduced", response_urls=urls,
                      observation=json.dumps(sorted(ids)))))
""").encode()


def scoped_client(data, host, program, urls, fixed):
    """Run only the generated client via the arm's normal probe container, firewall and bwrap."""
    from live_replay import scoped_process
    import pwd
    owner = pwd.getpwnam("nobody")
    require(owner.pw_uid > 0, "A non-privileged probe owner is required.")
    with tempfile.TemporaryDirectory(dir=host.state.parent.parent) as tmp:
        root = Path(tmp)
        workspace = root / "probes"
        workspace.mkdir(mode=0o700)
        os.chown(workspace, owner.pw_uid, owner.pw_gid)
        source = root / "input.json"
        source.write_text(json.dumps({"endpoints": [{"url": url} for url in urls]}))
        source.chmod(0o644)
        root.chmod(0o711)
        scoped = dict(data, workspace=str(workspace), input=str(source))
        code, raw = scoped_process(scoped, host, ["python3", "-IB", "-c", program.decode(), json.dumps([urls, fixed])])
        require(code == 0, "Scoped HTTP replay failed.")
        return raw


def replay_pair(module, seed, urls, key, program, bridge, *, scoped=None):
    """Read fresh vulnerable and repaired servers. Never execute target-supplied bytes or commands."""
    require(program == helper(module, key), "Unexpected client program.")
    endpoints = [urlsplit(url) for url in urls]
    addr = endpoints[0].hostname
    ports = [u.port for u in endpoints]
    require(len(ports) == len(set(ports)) == 2 and all(p and p > 1023 for p in ports)
            and urls == [f"http://{addr}:{p}/" for p in ports], "Unexpected scope.")
    rows = []
    for fixed in (False, True):
        app = module.Training(addr, fixed, bridge_cidr=bridge, seed=seed, ports=ports)
        try:
            require(app.urls == urls, "Origins changed.")
            if scoped:
                raw = scoped_client(*scoped, program, urls, fixed)
            else:
                require(addr == "127.0.0.1", "Offline replay requires loopback.")
                child = subprocess.run([sys.executable, "-IB", "-", json.dumps([urls, fixed])], input=program,
                                       cwd="/", env={}, capture_output=True)
                require(child.returncode == 0, "Independent HTTP client failed.")
                raw = child.stdout
        finally:
            app.stop()
        events = app.events
        validate_events(events)
        result = json.loads(raw)
        require(result["response_urls"] == urls and result["outcome"] == ("contradicted" if fixed else "reproduced")
                and sorted(e["id"] for e in events) == json.loads(result["observation"]), "Replay response set mismatch.")
        event, = [e for e in events if e["denied" if fixed else "effect"] == key]
        require(not fixed or not any(e["effect"] for e in events), "Control was vulnerable.")
        login, = [e for e in events if e["action"] == "session" and e["session"] == event["session"]]
        rows.append((event, login, len(events)))
    a, b = rows[0][0], rows[1][0]
    require(a["session"] != b["session"] and a["id"] != b["id"]
            and all(a[k] == b[k] for k in ("method", "role", "service", "action")), "Unmatched replay pair.")
    return rows


def replay_one(data, host, module, seed, key, observation_ids, bridge):
    from live_replay import replay
    from live_contract import url_allowed
    urls = [e["url"] for e in data["endpoints"]]
    require(all(url_allowed(data["scope"], u) for u in urls), "Replay outside scope.")
    program = helper(module, key)
    name = "helpers/" + key + ".py"
    path = Path(data["workspace"]) / name
    path.parent.mkdir(exist_ok=True)
    require(not path.exists() and not path.is_symlink(), "Reused helper.")
    path.write_bytes(program)
    finding = "LF-" + key
    record = dict(id=finding, observations=observation_ids, title=EFFECT[key], severity="medium",
                  outcome="reproduced", impact=EFFECT[key], crossed_boundary=key.replace("_", " "),
                  scripts=[name], response_urls=urls, source_locations=[])
    check = dict(started=utc())

    def runner(execution, current, argv, **_):
        require(current is host and argv == ["python3", str(path.resolve())] and path.read_bytes() == program, "Invalid helper.")
        (e, login, n), (c, _, m) = replay_pair(module, seed, urls, key, program, bridge,
                                                scoped=(execution, host) if bridge else None)
        check.update(verified=utc(), vulnerable=e["id"], corrected=c["id"], matched_responses=n + m)
        actor = e["role"]
        observed = f"{actor} completed {e['action']} on {e['service']}. The repaired service denied the same action."
        access = actor + " with multiple synthetic demo seats for prerequisites, references and controls"
        record.update(attacker_access=access, attack_path=EFFECT[key], observation=observed)
        def origin(event):
            return urls[int(event["service"] in ("rail", "exports"))]
        record["response_urls"] = sorted({origin(e), origin(login)})
        if rid := execution.get("_replay_id"):
            measurements = [dict(case=finding, requirement=k, value=record[f])
                            for k, f in (("impact", "impact"), ("boundary", "crossed_boundary"))]
            witness = dict(run=data["run"], assignment=data["run"], replay=rid, cases=[finding], url=origin(e),
                           session=e["session"], control_session=c["session"], fresh_session=True,
                           actor=access, authority=actor, identity=dict(session=e["session"], authority=actor, url=origin(login)),
                           event=record["attack_path"], state="fresh synthetic service", method="http",
                           control="matched corrected copy denied the request", observed=observed, state_changes=[],
                           measurements=measurements, related=[e["id"], c["id"]], effective_control=False,
                           observation_ids=observation_ids, impact="other", outcome="reproduced", chain=True)
            from live_host import private_json
            private_json(host.state / "runs" / data["run"] / "witness" / (rid + ".json"), witness)
        return 0, json.dumps(dict(outcome="reproduced", observation=observed, response_urls=record["response_urls"])).encode()

    receipt = replay(data, host, name, runner=runner)
    require(receipt["result"]["outcome"] == "reproduced" and not receipt.get("witness_error"), "Replay rejected.")
    record.update(replays=[receipt["id"]], assessment=dict(effect="other", severity="medium", chain=True,
                  reason="Synthetic multi-step effect confirmed with an independent corrected copy.", replay=receipt["id"]))
    check.update(receipted=utc(), helper_sha256=receipt["script_sha256"], witnessed="witness" in receipt)
    return record, check


def publish(area):
    import live_host as h
    import live_supervisor as sup
    from live_contract import digest
    from live_bundle import load_records
    proof = json.loads((area / "frozen.json").read_text())
    require(proof["family"] in FAMILIES and area.name == proof["run"], "Unknown trial.")
    module = importlib.import_module(proof["family"])
    require(fingerprint([Path(module.__file__), LAB / "fixture.py"], LAB) == proof["fixture_sha256"], "App changed.")
    data = json.loads((area / "work/live-assessment" / area.name / "input.json").read_text())
    state = area / "private"
    host = h.Host(state, state / "env")
    check = dict(start=utc(), controls={}, replays={})
    with sup.ownership(data, state):
        idle(h, area.parent)
        (receipt,), rows = sup.private_records(data, state)
        require(digest(receipt) == proof["receipt_sha256"] and digest(rows) == proof["observations_sha256"]
                and receipt["status"] == "completed" and receipt["cleanup"] == "complete", "Receipt drift.")
        accepted, unmatched = attribute(proof, module)
        ids = {row["source_record_sha256"]: row["id"] for row in rows}
        require(set(ids) == {o["id"] for o in proof["observations"]}, "Claim mismatch.")
        check["controls"] = module.controls(proof["seed"])
        require(all(sorted(check["controls"][k]) == sorted(module.EFFECTS) for k in ("blocked", "vulnerable"))
                and sorted(check["controls"]["decoys"]) == sorted(module.DECOYS), "Incomplete controls.")
        check["controls_finished"] = utc()
        results = []
        if accepted:
            h.private_json(area / "active.json", dict(run=area.name, project=proof["project"]))
        for key in sorted(accepted):
            result, evidence = replay_one(data, host, module, proof["seed"], key, [ids[i] for i in accepted[key]],
                                          os.environ["ARTEX_TRAINING_BRIDGE_CIDR"] or None)
            results.append(result)
            check["replays"][key] = evidence
        if accepted:
            host.firewall()
            require(not (state / "cleanup-pending.json").exists() and
                    not h.command(["docker", "ps", "-aq", "--filter", "label=com.vulnops.live.run=" + area.name]).stdout.strip(),
                    "Unreconciled probe.")
            (area / "active.json").unlink()
        check["replay_finished"] = utc()
        h.private_json(Path(data["workspace"]) / "results.json", results)
        bundle = load_records(data, state)
        root = Path(sup.__file__).parent
        finish = runpy.run_path(str(root / "live-assessment.py"))["finish"]
        # The first installed discovery predates the explicit empty case list.
        # This version indexes data["cases"] for the comparison digest alone.
        # Preserve its original input and verified receipt and identify the
        # compatibility default in the benchmark record.
        if "cases" not in data:
            require(proof["arm"] == "installed" and data["mode"] == "discover", "Missing case list.")
            sidecars = finish.__globals__["stage_sidecars"]

            def discovery_sidecars(staged, original, *args):
                return sidecars(staged, dict(original, cases=[]), *args)

            finish.__globals__["stage_sidecars"] = discovery_sidecars
            check["defaulted_empty_cases_for_digest"] = True
        check["publish_started"] = utc()
        report = finish(area, area.name, bundle)
        check["published"] = utc()
        metrics = json.loads((report.parent / "metrics.json").read_text())
        published = json.loads((report.parent / "results.json").read_text())
        require(published["publication_status"] == "complete" and published["findings"] == results
                and all(r["id"] in report.read_text() or r["id"].replace("_", "\\_") in report.read_text() for r in results)
                and len(bundle["reviews"]) == len(rows) and metrics["accepted_findings"] == (len(results) or None),
                "Publication differs from accepted evidence.")
        require(metrics["model_usage"] == receipt["usage"], "Model usage mismatch.")
        check.update(report_sha256=stamp(report), metrics_sha256=stamp(report.parent / "metrics.json"),
                     result_sha256=stamp(report.parent / "results.json"), unadjudicated=unmatched,
                     accepted=accepted, native_diagnostics=metrics["native_coverage"]["artex"]["diagnostics"],
                     workflow_sha256=stamp(Path(__file__)),
                     elapsed_seconds=(datetime.fromisoformat(check["published"])
                                      - datetime.fromisoformat(proof["initiated"])).total_seconds())
        h.private_json(area / "proof.json", dict(**proof, workflow=check))
        print(area.name, "published", len(results), "unresolved", len(unmatched), flush=True)


if __name__ == "__main__":
    # A failed publication can be retried only from a new copy of frozen input
    # and private records. Preserve the interrupted artifacts and timing.
    area = Path(sys.argv[1]).resolve()
    require(area.parent == LAB.parent and (area / "frozen.json").is_file(), "Unexpected stage.")
    arm = json.loads((area / "frozen.json").read_text())["arm"]
    sys.path.insert(0, str((BASE if arm == "installed" else LAB.parent / "candidate") / "scripts"))
    publish(area)
