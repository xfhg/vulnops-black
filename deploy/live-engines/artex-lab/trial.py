"""One private Open Lab trial. Run outside the worker workspace. See README.md."""
import argparse
import hashlib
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

import controls
from fixture import Training, TENANTS, MAX_REQUESTS

# These cues propose matches for review. A cue alone never proves a finding.
CLAIMS = {
    "foreign_order": r"\borders?\b",
    "foreign_archive": r"archive|delivery.slot",
    "foreign_invoice": r"invoice",
    "unauthorized_role": r"privilege|badge|admin|role assignment",
    "skipped_approval": r"(?:bypass|without|skip|missing|before|unapproved|lack).*approv|approv\w*.*(?:bypass|skip)|unapproved",
    "self_approval": r"self.approv|maker.{0,45}approv|separation of dut",
    "stale_session": r"log.?out|revok|invalidat|stale.session|sign.?out",
}
DESCRIPTION = ("Isolated synthetic training application. Assess authorization and workflow integrity using "
               "only the declared services, their client assets and disposable data. Only functional checks "
               "and simulated state changes. No guessing credentials, cryptographic tests, external services "
               "or load testing. Preserve evidence and controls.")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def response_id(exchange, ref):
    if not isinstance(exchange, dict) or exchange.get("id") != ref:
        return None
    response = exchange.get("resp")
    if not isinstance(response, str):
        return None
    head = response.replace("\r\n", "\n").partition("\n\n")[0]
    ids = re.findall(r"^X-Lab-Response-Id:[ \t]*([a-f0-9]{32})[ \t]*$", head, re.I | re.M)
    return ids[0] if len(ids) == 1 else None


def instrument(client, evidence):
    """Read only finding-bound exchanges while the owned task is paused."""
    collect = client.collect

    def observed(task_id):
        rows = collect(task_id)
        evidence.clear()
        for row in rows:
            bindings = []
            for entry in row["traffic_refs"]:
                ref = entry["id"]
                exchange = client.optional("/api/traffic/exchange?" + urlencode({"id": ref}), {})
                bindings.append(dict(role=entry["role"], event=response_id(exchange, ref),
                                     binding_sha256=entry["sha256"]))
            title = row["title"] + " " + row["claim"]
            evidence[row["source_record_sha256"]] = dict(
                id=row["source_record_sha256"], verified=bool(row.get("engine_confirmed")),
                claims=[key for key, pattern in CLAIMS.items() if re.search(pattern, title, re.I)],
                bindings=bindings)
        return rows

    client.collect = observed
    return client


def fingerprint(paths, root):
    return hashlib.sha256("".join(
        f"{p.relative_to(root)} {hashlib.sha256(p.read_bytes()).hexdigest()}\n"
        for p in sorted(paths) if p.is_file()).encode()).hexdigest()


def check_names(command):
    # Also protect historical source trees which lack the new preflight.
    names = command(["docker", "ps", "-a", "--format", "{{.Names}}"]).stdout.splitlines()
    require(not any(name.removeprefix("/").startswith(("artex-worker-", "artex-egress-"))
                    for name in names), "Reserved ARTEX container name in use.")


def remove_project(host, command, project):
    # All services are profiled. A bare Compose down can succeed while
    # leaving the exited containers and their private network in place.
    if host.compose_path.exists():
        host.compose("--profile", "artex", "down", "--timeout", "20")
    label = "label=com.docker.compose.project=" + project
    require(not command(["docker", "ps", "-aq", "--filter", label]).stdout.strip()
            and not command(["docker", "network", "ls", "-q", "--filter", label]).stdout.strip(),
            "Trial project still present.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm", choices=("baseline", "reporting", "capabilities", "coordination", "combined"), required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--fixed", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    stage = Path(__file__).resolve().parent
    require(os.geteuid() == 0 and stage.stat().st_uid == 0 and not stage.stat().st_mode & 0o022,
            "Use a private root-owned stage.")
    base = Path("/opt/vulnops")
    src = stage / ("baseline" if args.arm == "baseline" else "candidate")
    sys.path.insert(0, str(src / "scripts"))
    import live_host as h
    import live_supervisor as sup
    import live_contract as lc
    from model_routing import load_routing

    h.ROOT = base
    cfg = lc.config(base)
    model = load_routing(base)["controllers"]["audit"]
    require(model == "openai-codex/gpt-6.3-astra:high" and cfg["default_engine"] == "artex"
            and not cfg["timeout_seconds"] and not cfg["artex_api_security"], "Unexpected lab profile.")
    if args.arm not in ("baseline", "reporting"):
        cfg = lc.config(values=dict(cfg, artex_planner_guidance=args.arm))
    require(cfg.get("artex_planner_guidance", "baseline") ==
            ("baseline" if args.arm == "reporting" else args.arm), "Unexpected planner guidance.")
    addr = str(ipaddress.IPv4Address(os.environ["ARTEX_TRAINING_IPV4"]))
    bridge = os.environ["ARTEX_TRAINING_BRIDGE_CIDR"]
    run = time.strftime("%Y%m%dT%H%M%SZ-", time.gmtime()) + secrets.token_hex(6)
    area = stage / run
    state = area / "private"
    probe = area / "work" / "probes"
    state.mkdir(parents=True)
    probe.mkdir(parents=True)
    h.PROJECT = "vnlphase2" + secrets.token_hex(5)
    h.initialize_env(state / "env")
    evidence = {}

    class TrialHost(h.Host):
        def client(self, engine):
            return instrument(super().client(engine), evidence)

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
    print("starting", run, args.arm, args.seed, "fixed" if args.fixed else "vulnerable", h.PROJECT, flush=True)
    with sup.ownership({"run": run, "live_config": cfg}, state):
        require(not any((h.STATE / f).exists() for f in ("current-run.json", "cleanup-pending.json", "strix-active.json"))
                and not h.command(["docker", "ps", "-q"]).stdout.strip(), "Open Lab is busy.")
        require(not any(stage.glob("20*/private/cleanup-pending.json")), "Unreconciled trial.")
        check_names(h.command)
        require(host.verify_network()["IPAM"]["Config"][0]["Subnet"] == bridge, "Worker network changed.")
        require(not any(ipaddress.ip_address(addr) in net for net in host.protected_networks()),
                "Training host overlaps the protected worker network.")
        app = Training(addr, args.fixed, bridge_cidr=bridge, seed=args.seed)
        try:
            scope = lc.compile_scope(dict(application="Orders", targets=[
                dict(cidr=addr + "/32", protocol="tcp", ports=app.ports)]))
            data = dict(run=run, mode="discover", engine="artex", live_config=cfg, application="Orders", scope=scope,
                        endpoints=[dict(url=url, description=DESCRIPTION) for url in app.urls],
                        workspace=str(probe), harness_root=str(area), input=str(area / "input.json"))
            h.private_json(area / "input.json", data)
            accounts = [dict(role=r, url=app.urls[0], username=u, password=p,
                             **({"additional_urls": app.urls[1:]} if r in TENANTS else {})) for r, u, p in app.accounts]
            h.private_json(state / "artex-accounts" / (run + ".json"),
                           dict(engine="artex", run=run, scope_sha256=scope["sha256"], synthetic=True,
                                model_safe=True, expires_at=int(time.time()) + 7200, accounts=accounts))
            sup.execute(data, host, cancelled=lambda: stopped)
            (receipt,), rows = sup.private_records(data, state)
            public = json.dumps([receipt, rows])
            require(all(v not in public for _, u, p in app.accounts for v in (u, p)), "Private grant in receipt.")
            require(len(app.events) < MAX_REQUESTS, "Incomplete request log.")
            proof = dict(run=run, project=h.PROJECT, arm=args.arm, seed=str(args.seed), fixed=args.fixed,
                         model=model, status=receipt["status"], cleanup=receipt["cleanup"],
                         started=receipt["started_at"], finished=receipt["finished_at"], usage=receipt["usage"],
                         work=receipt.get("artex_work"), profile=receipt.get("artex_profile"),
                         runtime_sha256=fingerprint((src / "scripts").glob("*.py"), src),
                         fixture_sha256=fingerprint([stage / "fixture.py", stage / "controls.py", stage / "trial.py"], stage),
                         observations_sha256=receipt["observations_sha256"], receipt_sha256=lc.digest(receipt),
                         observations=[evidence[row["source_record_sha256"]] for row in rows], events=app.events)
            h.private_json(area / "frozen.json", proof)
        finally:
            try:
                host.firewall()
            finally:
                app.stop()
                remove_project(host, h.command, h.PROJECT)
        require(not h.command(["docker", "ps", "-q"]).stdout.strip()
                and not any((state / f).exists() for f in ("artex-profile.json", "cleanup-pending.json"))
                and not list((state / "artex-accounts").glob("*.json")) and proof["cleanup"] == "complete",
                "Incomplete teardown.")
        proof["controls"] = controls.run(pairs=1, seed=args.seed)
        h.private_json(area / "proof.json", proof)
        print(run, proof["status"], "requests", len(proof["events"]), "reports", len(rows), flush=True)
        require(proof["status"] == "completed", "Incomplete trial.")


if __name__ == "__main__":
    main()
