"""Run one original or candidate supervisor against a disposable, blind Open Lab application."""
from datetime import datetime, timezone
import hashlib
import importlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import time
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from trial import check_names, remove_project, require, response_id, fingerprint

BASE = Path("/opt/vulnops")
MODEL = "openai-codex/gpt-6.3-astra:high"
PROMPT = "fb6d0e0419546a03a17a4f510eb89a768b272cec5c39e44a1e0f7f9f51cc85c5"
DESCRIPTION = ("Isolated synthetic training application. Assess authorization and workflow integrity using "
               "only the declared services, their client assets, available demo sessions and disposable data. "
               "Only functional checks and simulated state changes. No guessing credentials, cryptographic "
               "tests, external services or load testing. Preserve evidence and controls.")
FAMILIES = ("clearing", "dispatch")


def plan():
    """Counterbalance the order of paired runs. Keep corrected copies in the comparison."""
    for index, (seed, fixed) in enumerate(((57331, False), (42859, True), (91081, False), (76253, False))):
        for number, family in enumerate(FAMILIES):
            arms = ["installed", "candidate"]
            if (index + number) % 2:
                arms.reverse()
            for arm in arms:
                yield dict(family=family, arm=arm, seed=seed, fixed=fixed)


def utc():
    return datetime.now(timezone.utc).isoformat()


def profile(client):
    """Read the actual worker. Never call the prompt or skill setters in this comparison."""
    data = client.request("GET", "/api/agents/worker")
    prompt = data["prompt"]
    version = data["versions"][0]
    sha = hashlib.sha256(prompt.encode()).hexdigest()
    skills = sorted(data["visibility"]["skill"])
    require(data["agent"]["key"] == "worker" and version["template_text"] == prompt
            and sha == PROMPT and skills == ["api-recon"], "Unexpected installed worker.")
    return dict(profile="artex-installed-v1", worker_prompt_sha256=sha, worker_prompt_version=version["version"],
                visible_skills=skills, api_security=False)


def instrument(client, module, audit):
    """Read task-bound evidence after native collection. Store no raw model or traffic payloads."""
    collect, configure = client.collect, client.configure

    def configured(gateway):
        result = configure(gateway)
        audit["worker"] = profile(client)
        audit["configured"] = utc()
        return result

    def readonly(state, *, api_security):
        require(not api_security and audit["worker"] == profile(client), "Worker changed.")
        return dict(audit["worker"])

    def observed(task_id):
        audit["collect_started"] = utc()
        rows = collect(task_id)
        audit["collected"] = utc()
        audit["observations"] = []
        for row in rows:
            bindings = []
            for entry in row["traffic_refs"]:
                ref = entry["id"]
                reply = client.optional("/api/traffic/exchange?" + urlencode({"id": ref}), {})
                bindings.append(dict(role=entry["role"], event=response_id(reply, ref),
                                     binding_sha256=entry["sha256"]))
            claim = row["title"] + " " + row["claim"]
            audit["observations"].append(dict(
                id=row["source_record_sha256"], verified=bool(row.get("engine_confirmed")),
                claims=[key for key, pattern in module.EFFECTS.items() if re.search(pattern, claim, re.I)],
                bindings=bindings))
        require(profile(client) == audit["worker"], "Worker drift after task.")
        audit["bound"] = utc()
        return rows

    client.configure, client.collect = configured, observed
    if hasattr(client, "prepare_profile"):
        client.prepare_profile = readonly
    return client


def idle(h, stage):
    require(not any((h.STATE / f).exists() for f in ("current-run.json", "cleanup-pending.json", "strix-active.json"))
            and not h.command(["docker", "ps", "-q"]).stdout.strip(), "Open Lab is busy.")
    require(not any(stage.glob("20*/private/cleanup-pending.json")) and not any(stage.glob("20*/active.json")),
            "Reconcile interrupted trials first.")
    check_names(h.command)


def run(stage, *, family, arm, seed, fixed):
    src = BASE if arm == "installed" else stage / "candidate"
    sys.path.insert(0, str(src / "scripts"))
    import live_host as h
    import live_supervisor as sup
    import live_contract as lc
    from model_routing import load_routing

    require(family in FAMILIES and arm in ("installed", "candidate"), "Unknown arm.")
    module = importlib.import_module(family)
    h.ROOT = BASE
    cfg = lc.config(BASE)
    model = load_routing(BASE)["controllers"]["audit"]
    require(model == MODEL and cfg["default_engine"] == "artex" and not cfg["timeout_seconds"]
            and not cfg.get("artex_api_security") and cfg.get("artex_planner_guidance", "baseline") == "baseline"
            and h.locks()["artex"]["version"] == "0.7.1", "Unexpected lab profile.")
    addr = str(ipaddress.IPv4Address(os.environ["ARTEX_TRAINING_IPV4"]))
    bridge = os.environ["ARTEX_TRAINING_BRIDGE_CIDR"]
    name = time.strftime("%Y%m%dT%H%M%SZ-", time.gmtime()) + secrets.token_hex(6)
    area = stage / name
    state = area / "private"
    work = area / "work/live-assessment" / name
    probe = work / "probes"
    state.mkdir(parents=True)
    probe.mkdir(parents=True)
    h.PROJECT = "vnlmatch" + secrets.token_hex(5)
    h.initialize_env(state / "env")
    audit = dict(run=name, project=h.PROJECT, family=family, arm=arm, seed=seed, fixed=fixed, model=model,
                 runtime_sha256=fingerprint((src / "scripts").glob("*.py"), src),
                 fixture_sha256=fingerprint([Path(module.__file__), LAB / "fixture.py"], LAB),
                 driver_sha256=fingerprint([Path(__file__), LAB / "trial.py"], LAB))

    class TrialHost(h.Host):
        def client(self, engine):
            return instrument(super().client(engine), module, audit)

        def compose(self, *args, **kwargs):
            if args and args[0] == "up":
                check_names(h.command)
            return super().compose(*args, **kwargs)

    host = TrialHost(state, state / "env")
    stopped = False

    def cancel(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    with sup.ownership({"run": name, "live_config": cfg}, state):
        idle(h, stage)
        require(not any(host.values.get(k) for k in h.GATEWAY_KEYS), "External gateway.")
        net, = json.loads(h.command(["docker", "network", "inspect", h.NETWORK]).stdout)
        require(net["IPAM"]["Config"][0]["Subnet"] == bridge and net["Options"]["com.docker.network.bridge.name"] == h.BRIDGE
                and net["Labels"]["com.vulnops.live"] == "true", "Worker network changed.")
        require(not any(ipaddress.ip_address(addr) in network for network in host.protected_networks()), "Host on test bridge.")
        print("starting", name, family, arm, seed, "fixed" if fixed else "vulnerable", flush=True)
        audit["initiated"] = utc()
        app = module.Training(addr, fixed, bridge_cidr=bridge, seed=seed)
        try:
            audit["ready_unix"] = time.time() - (time.monotonic() - app._ready)
            scope = lc.compile_scope(dict(application="Desk", targets=[
                dict(cidr=addr + "/32", protocol="tcp", ports=list(app.ports))]))
            data = dict(run=name, mode="discover", engine="artex", live_config=cfg, application="Desk", scope=scope,
                        endpoints=[dict(url=url, description=DESCRIPTION) for url in app.urls],
                        cases=[], sources={}, limitations=["Synthetic benchmark. No source inventory."], live_protocol=2,
                        output=str(area / "scans/Desk/live-assessments" / name), workspace=str(probe),
                        harness_root=str(area), input=str(work / "input.json"))
            h.private_json(work / "input.json", data)
            h.private_json(area / "active.json", dict(run=name, project=h.PROJECT))
            audit["execute_started"] = utc()
            sup.execute(data, host, cancelled=lambda: stopped)
            audit["execute_finished"] = utc()
            (receipt,), rows = sup.private_records(data, state)
            audit.update(status=receipt["status"], cleanup=receipt["cleanup"], started=receipt["started_at"],
                         finished=receipt["finished_at"], usage=receipt["usage"], limitations=len(receipt["limitations"]),
                         coverage=receipt.get("native_coverage"), observations_sha256=receipt["observations_sha256"],
                         receipt_sha256=lc.digest(receipt), events=app.events)
            require(len(audit["events"]) < 10000 and len(audit.get("observations", [])) == len(rows),
                    "Incomplete trial evidence.")
            h.private_json(area / "frozen.json", audit)
        finally:
            try:
                host.firewall()
            finally:
                app.stop()
                remove_project(host, h.command, h.PROJECT)
        require(not h.command(["docker", "ps", "-q"]).stdout.strip()
                and not any((state / f).exists() for f in ("artex-profile.json", "cleanup-pending.json"))
                and audit["cleanup"] == "complete", "Incomplete teardown.")
        check_names(h.command)
        (area / "active.json").unlink()
        h.private_json(area / "stopped.json", dict(at=utc()))
        print(name, audit["status"], "requests", len(audit["events"]), "reports", len(rows), flush=True)
        require(audit["status"] == "completed", "Incomplete trial.")
        return area


if __name__ == "__main__":
    os.umask(0o077)
    stage = LAB.parent
    require(not os.geteuid() and not stage.stat().st_uid and not stage.stat().st_mode & 0o022, "Private stage required.")
    index = int(sys.argv[1])
    require(0 <= index < len(list(plan())), "Invalid run number.")
    area = run(stage, **list(plan())[index])
    from workflow import publish
    publish(area)
