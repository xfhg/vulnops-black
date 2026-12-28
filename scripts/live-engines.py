#!/usr/bin/env python3
"""Install, supervise, replay, and publish the pinned live-testing engines."""
from __future__ import annotations

import argparse
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import sys
import time
import live_cleanup

from live_contract import ENGINES, ROOT, atomic_json, checked_json, config, safe_text, selected_engines
from live_host import STATE, GATEWAY_KEYS, Host, close_firewall, command, gateway, initialize_env, prepare_artex
from live_assignments import bind, stopped as stopped_run, stop as mark_stopped
from live_supervisor import LOCK, OwnerBusy, host_lock, cancel_run, execute, now, owner_alive, ownership, owns_run, prepared, recover_orphans


def load_program(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def maintenance(name):
    return {"run": "maintenance-" + name, "engine": "both", "live_config": config(), "input": ""}


def doctor(host):
    images = {}
    for name, pin in host.pins.items():
        if not isinstance(pin, dict) or "image" not in pin:
            continue
        result = command(["docker", "image", "inspect", pin["image"]], check=False)
        if result.returncode:
            images[name] = {"installed": False}
        else:
            row = json.loads(result.stdout)[0]
            revision = row.get("Config", {}).get("Labels", {}).get("org.opencontainers.image.revision")
            images[name] = {"installed": True, "expanded_bytes": row["Size"],
                            "platform_matches": (row["Os"], row["Architecture"]) == ("linux", "amd64")}
            if name == "strix":
                from live_strix import installed
                images[name]["cli_installed"] = installed(host.state, pin)
                # The release images can inherit the base image's revision label.
                images[name]["digest_matches"] = any(ref.endswith("@" + pin["image"].split("@")[1]) for ref in row["RepoDigests"])
            else:
                images[name]["revision_matches"] = not pin.get("revision") or pin["revision"] == revision
    for name, component in (("artex-worker", "worker"), ("artex-egress-proxy", "proxy"), ("artex", "controller")):
        try:
            prepare_artex(host.pins, component, offline=True)
            images[name]["prepared"] = True
        except RuntimeError:
            images[name]["prepared"] = False
    return {"platform": platform.system() + "/" + platform.machine(), "compose": command(["docker", "compose", "version", "--short"]).stdout.strip(),
            "gateway_configured": gateway(host.values, required=False) is not None, "images": images,
            "model_source": "external" if any(host.values.get(k) for k in GATEWAY_KEYS) else "audit",
            "free_disk_gib": host.disk_check(), "firewall_present": command(["nft", "list", "table", "inet", "vulnops_live"], check=False).returncode == 0,
            "running": {name: host.is_running(name) for name in ENGINES}}


def recover(watchdog, *, cancelling=None):
    lease = STATE / "current-run.json"
    pending = STATE / live_cleanup.PENDING

    def idle():
        return not any(os.path.lexists(p) for p in (lease, pending, STATE / "strix-active.json"))

    if watchdog and idle():
        return 0
    try:
        with host_lock(STATE, LOCK):
            if watchdog and idle():
                return 0
            # Revoke first. Neither user configuration nor Docker nor JSON parsing
            # may prevent denial once the lock has proved there is no active owner.
            close_firewall()
            old = None
            if os.path.lexists(lease):
                try:
                    old = checked_json(lease)
                    if (not isinstance(old, dict) or not isinstance(old.get("run"), str) or not old["run"]
                            or type(old.get("pid")) is not int or old["pid"] <= 1
                            or not isinstance(old.get("start_ticks"), str) or not old["start_ticks"].isdecimal()):
                        raise ValueError("invalid run lease")
                except (ValueError, RecursionError):
                    if lease.is_symlink() or not lease.is_file() or not live_cleanup.pending(STATE):
                        raise RuntimeError("unreadable lease without independent cleanup ownership") from None
                    # Keep the original in place until the independent record has been reconciled.
                    with lease.open("rb") as stream:
                        key = hashlib.file_digest(stream, "sha256").hexdigest()
                    archive = STATE / ("damaged-lease-" + key)
                    if not archive.exists():
                        os.link(lease, archive)
                        live_cleanup.sync_directory(STATE)
                    old = None
            record = live_cleanup.pending(STATE)
            if cancelling and any(r and r.get("run") != cancelling for r in (old, record)):
                raise RuntimeError("another live run owns recovery")
            if not old and not record and (STATE / "strix-active.json").exists():
                raise RuntimeError("unowned Strix state requires reconciliation")
            if old or record:
                recover_orphans(Host(), old)
            if os.path.lexists(lease):
                lease.unlink()
                live_cleanup.sync_directory(STATE)
    except OwnerBusy:
        if not watchdog:
            raise
        # A routine timer tick never changes the firewall of a live lock holder.
        try:
            current = checked_json(lease)
        except (ValueError, OSError, RecursionError):
            return 0
        if owner_alive(current) and current.get("deadline") and current["deadline"] < time.time():
            cancel_run(current["run"], STATE)
        return 0
    return 0 if watchdog or cancelling else print_result({"status": "recovered"})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("install").add_argument("--offline", action="store_true")
    for action in ("doctor", "firewall-closed", "gateway-check"):
        sub.add_parser(action)
    sub.add_parser("bootstrap").add_argument("--engine", choices=(*ENGINES, "both"), default="both")
    for action in ("run", "continue", "finish", "shell", "replay"):
        p = sub.add_parser(action)
        p.add_argument("--input", type=Path, required=True)
        if action == "shell":
            p.add_argument("--command", required=True)
            p.add_argument("--cwd", type=Path)
            p.add_argument("--timeout", type=float, default=None, help=argparse.SUPPRESS)
        if action == "replay":
            p.add_argument("--helper", required=True)
    sub.add_parser("cancel").add_argument("--run", required=True)
    sub.add_parser("recover").add_argument("--watchdog", action="store_true")
    args = parser.parse_args(argv)
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        parser.exit(1, "[live-engines] Linux AMD64 is required\n")
    if os.geteuid() != 0:
        # Only the logging session ID crosses sudo. OMP runs as the audit operator.
        os.execvp("sudo", ["sudo", "-n", "--preserve-env=VULNOPS_LOG_SESSION", "--", sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]])
    stopped = False
    def stop(_signal, _frame):
        nonlocal stopped
        stopped = True
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    stopped_by_signal = lambda: stopped
    try:
        if args.action == "firewall-closed":
            close_firewall()
            return 0
        if args.action == "recover":
            return recover(args.watchdog)
        if args.action == "cancel":
            try:
                signalled = cancel_run(args.run, STATE)
            except (OSError, ValueError, RecursionError):
                # A corrupt lease cannot authenticate a PID. Revoke if the lock is free.
                recover(False, cancelling=args.run)
                raise
            recover(False, cancelling=args.run)
            return print_result({"run": args.run, "cancelled": signalled, "cleanup": "complete"})
        if args.action == "install":
            with ownership(maintenance("install"), lease_seconds=18000):
                initialize_env()
                host = Host()
                result = host.install(lambda value: print("[live-engines] " + value, file=sys.stderr, flush=True), offline=args.offline)
            return print_result(result)
        host = Host()
        if args.action == "doctor":
            result = doctor(host)
        elif args.action == "gateway-check":
            with ownership(maintenance("gateway-check"), lease_seconds=180), host.model_access():
                result = host.check_gateway()
        elif args.action == "bootstrap":
            result = []
            with ownership(maintenance("bootstrap"), recover=lambda old: recover_orphans(host, old), lease_seconds=1200):
                for engine in selected_engines(args.engine):
                    if stopped:
                        raise InterruptedError("bootstrap cancelled")
                    host.verify_network()
                    guard = live_cleanup.begin(host, maintenance("bootstrap"), "bootstrap", engine=engine)
                    client = None
                    try:
                        host.disk_check()
                        if stopped:
                            raise InterruptedError("bootstrap cancelled")
                        client = host.start(engine, cancelled=stopped_by_signal, guard=guard)
                        row = {"engine": engine, "checked_at": now(), "version": client.health().get("version"),
                               "revision": host.pins[engine]["revision"], "authenticated": True, "stored_task_count": len(client.tasks())}
                        result.append(row)
                    finally:
                        live_cleanup.finish_engine(host, guard, client)
                atomic_json(host.state / "bootstrap-receipt.json", result)
        else:
            data = prepared(args.input)
            def cancelled():
                if stopped_by_signal() or not owns_run(host.state, data["run"]):
                    mark_stopped(host.state, data["run"])
                    return True
                return stopped_run(host.state, data["run"])
            with ownership(data, recover=lambda old: recover_orphans(host, old)):
                if args.action != "finish" and (Path(data["output"]).exists() or cancelled()):
                    raise ValueError("the live run has been closed or cancelled")
                if args.action == "continue" and not data.get("investigation_version"):
                    raise ValueError("continuations require a new verification investigation")
                if data.get("investigation_version") and args.action in {"run", "continue"}:
                    from live_gaps import dispatch
                    result = dispatch(data, host, follow=args.action == "continue", cancelled=cancelled)
                elif args.action == "run":
                    result = execute(data, host, cancelled=cancelled)
                elif args.action == "shell":
                    from live_replay import scoped_process
                    code, output = scoped_process(data, host, ["/bin/bash", "-o", "pipefail", "-c", args.command],
                                                  cwd=args.cwd, cancelled=cancelled)
                    print(safe_text(output.decode("utf-8", errors="replace")), end="")
                    return code if 0 <= code <= 255 else 1
                elif args.action == "replay":
                    from live_replay import replay
                    if data.get("investigation_version"):
                        bind(data, host.state)
                    result = replay(data, host, args.helper, cancelled=cancelled)
                else:
                    from live_bundle import load_records
                    bundle = load_records(data, host.state)
                    module = load_program("live-verification" if data["mode"] == "verify" else "live-assessment")
                    report = module.finish(ROOT, data["run"], bundle=bundle, host=host, cancelled=cancelled)
                    print(report)
                    return 0
        return print_result(result)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        parser.exit(1, "[live-engines] " + safe_text(str(exc), 1500) + "\n")


def print_result(result):
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
