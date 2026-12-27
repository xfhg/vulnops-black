"""Receipt-driven, single-owner execution of external live engines."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import signal
import time

from live_artex import attend
from live_api import TransportError
from live_assignments import current, stop, stopped
from advantage_contract import component, inside
from live_contract import ENGINES, ROOT, atomic_json, checked_json, checked_publication, config, digest, locks, safe_text, selected_engines, url_allowed, validate_compiled
from live_contract import mirror_json
from live_host import STATE
from live_metrics import counters, supervisor_cost
from workflow_log import transition

TERMINAL = {"done", "completed", "failed", "timeout", "cancelled", "archived"}
LOCK = Path("/run/lock/vulnops-live.lock")


def now():
    return datetime.now(timezone.utc).isoformat()


def prepared(path):
    path = inside(ROOT / "work", Path(path))
    data = checked_json(path)
    run = component(data.get("run"))
    mode = data.get("mode")
    area = "live-verification" if mode == "verify" else "live-assessment" if mode == "discover" else None
    expected = ROOT / "work" / str(area) / run / "input.json"
    if area is None or path != expected.resolve() or data.get("input") != str(path) or data.get("harness_root") != str(ROOT):
        raise ValueError("live-engine input is not owned by this harness")
    expected_workspace = expected.parent / "probes"
    if inside(ROOT, data.get("workspace", "")) != expected_workspace.resolve():
        raise ValueError("live workspace differs from its prepared owner")
    validate_compiled(data["scope"])
    config(values=data["live_config"])
    if not selected_engines(data["engine"]) and mode != "verify":
        raise ValueError("discovery requires an external engine")
    if data["application"] != data["scope"]["application"]:
        raise ValueError("live application differs from scope")
    output_area = "live-verifications" if mode == "verify" else "live-assessments"
    expected_output = ROOT / "scans" / component(data["application"]) / output_area / run
    if inside(ROOT, data.get("output", "")) != expected_output.resolve() or data.get("target") != str(ROOT / "target"):
        raise ValueError("live output differs from its prepared owner")
    if not data.get("endpoints") or not all(url_allowed(data["scope"], row["url"]) for row in data["endpoints"]):
        raise ValueError("prepared starting routes are outside the live scope")
    return data


def process_start(pid):
    try:
        fields = Path(f"/proc/{int(pid)}/stat").read_text().rsplit(") ", 1)[1].split()
        return None if fields[0] in {"Z", "X"} else fields[19]
    except (OSError, ValueError, IndexError):
        return None


def owner_alive(lease):
    return bool(lease.get("start_ticks")) and process_start(lease.get("pid", 0)) == lease["start_ticks"]


def owns_run(state, run):
    """Check the live process identity before opening access and while probes run."""
    try:
        lease = checked_json(Path(state) / "current-run.json")
        return (isinstance(lease, dict) and lease.get("run") == run
                and lease.get("pid") == os.getpid() and owner_alive(lease))
    except (OSError, ValueError, TypeError):
        return False


@contextmanager
def ownership(data, state=STATE, lock_path=LOCK, *, recover=None, lease_seconds=None):
    state, lock_path = Path(state), Path(lock_path)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lease = checked_json(state / "current-run.json") if (state / "current-run.json").is_file() else {}
            raise RuntimeError("live engine is busy with run " + str(lease.get("run", "unknown"))) from None
        if recover:
            previous = checked_json(state / "current-run.json") if (state / "current-run.json").is_file() else None
            recover(previous)
        # Live work is owned by a process identity, independent of elapsed time.
        lease = {"run": data["run"], "pid": os.getpid(), "start_ticks": process_start(os.getpid()),
                 "deadline": time.time() + lease_seconds if lease_seconds else 0,
                 "input": data.get("input", ""), "started_at": now()}
        atomic_json(state / "current-run.json", lease)
        try:
            yield
        finally:
            (state / "current-run.json").unlink(missing_ok=True)


def private_records(data, state=STATE, *, complete=True):
    receipts, observations = [], []
    for engine in selected_engines(data["engine"]):
        directory = Path(state) / "runs" / data["run"] / engine
        if not (directory / "receipt.json").is_file():
            if complete:
                raise ValueError("missing " + engine + " execution receipt")
            continue
        receipt = checked_publication(checked_json(directory / "receipt.json"), "live-engine.schema.json", "receipt")
        rows = checked_json(directory / "observations.json") if (directory / "observations.json").is_file() else []
        if receipt["run"] != data["run"] or receipt["engine"] != engine or receipt["input_sha256"] != digest(data) or receipt["scope_sha256"] != data["scope"]["sha256"]:
            raise ValueError("engine receipt does not belong to this input")
        if receipt["observations_sha256"] != digest(rows) or receipt["observation_count"] != len(rows):
            raise ValueError("engine observation integrity check failed")
        if complete and (receipt["cleanup"] == "pending" or receipt["status"] in {"prepared", "running"}):
            raise ValueError("engine job has not closed")
        for row in rows:
            checked_publication(row, "live-engine.schema.json", "observation")
            if row["engine"] != engine or row["task_id"] != receipt["task_id"] or row["id"] != f"{engine}:{row['task_id']}:{row['finding_id']}":
                raise ValueError("engine finding identity mismatch")
        receipts.append(receipt)
        observations.extend(rows)
    if len({r["id"] for r in observations}) != len(observations):
        raise ValueError("duplicate observation identity")
    return receipts, observations


def new_receipt(data, engine, pins, model, *, wall_time=time.time, not_started=None):
    closed = not_started is not None
    return {"schema_version": "2.0", "run": data["run"], "engine": engine,
            **{key: pins[engine][key] for key in ("version", "revision", "image")},
            "scope_sha256": data["scope"]["sha256"], "input_sha256": digest(data), "model": model, "task_id": None,
            "status": "not_started" if closed else "prepared", "started_at": None if closed else now(),
            "deadline_unix": 0,
            "finished_at": now() if closed else None, "usage": {}, "observation_count": 0,
            "observations_sha256": digest([]), "cleanup": "complete" if closed else "pending",
            "limitations": [not_started] if closed else []}


def save_record(directory, receipt, rows):
    receipt["observation_count"] = len(rows)
    receipt["observations_sha256"] = digest(rows)
    for row in rows:
        checked_publication(row, "live-engine.schema.json", "observation")
    checked_publication(receipt, "live-engine.schema.json", "receipt")
    atomic_json(directory / "observations.json", rows)
    atomic_json(directory / "receipt.json", receipt)


def terminal_status(status):
    return "completed" if status in {"done", "completed"} else "timeout" if status == "timeout" else "cancelled" if status == "cancelled" else "failed"


def recover_orphans(host, previous=None):
    """Called while holding the host lock; never starts an engine."""
    host.firewall()
    data = None
    if previous and previous.get("input"):
        try:
            parent = prepared(previous["input"])
            data = current(parent, host.state)
            if data.get("investigation_version") and "assignment" not in data:
                data = None  # The supervisor exited during preparation or an exploratory shell.
        except (OSError, ValueError, KeyError):
            pass
    errors = []
    for engine in ENGINES:
        client, task_id, receipt, rows, native_status = None, None, None, [], None
        directory = host.state / "runs" / data["run"] / engine if data else None
        if directory and (directory / "receipt.json").is_file():
            receipt = checked_json(directory / "receipt.json")
            if receipt.get("cleanup") == "complete" and receipt.get("status") not in {"prepared", "running"}:
                receipt = None
            else:
                task_id = receipt.get("task_id")
        try:
            if host.is_running(engine):
                client = host.client(engine)
                client.authenticate()
                tasks = client.tasks()
                if receipt and not task_id:
                    matches = [task for task in tasks if task.get("name") == "vulnops-" + data["run"] + "-" + engine]
                    if len(matches) > 1:
                        raise ValueError("multiple native tasks claim the interrupted run")
                    if matches:
                        task_id = receipt["task_id"] = str(matches[0]["id"])
                for task in tasks:
                    if str(task.get("id")) == task_id:
                        native_status = task.get("status")
                    client.pause(task["id"])
                if receipt and task_id:
                    rows = client.collect(task_id)
                    receipt["usage"] = {k: v for k, v in client.usage(task_id).items() if type(v) in {int, float}}
        except Exception as exc:
            if receipt:
                receipt["limitations"].append("Orphan recovery collection: " + safe_text(str(exc), 400))
        try:
            host.cleanup(engine, client, task_id)
            cleanup = "complete"
        except Exception as exc:
            cleanup = "failed"
            errors.append(safe_text(str(exc), 500))
        if receipt:
            if not rows and (directory / "observations.json").is_file():
                rows = checked_json(directory / "observations.json")
            status = terminal_status(native_status) if native_status in TERMINAL else "timeout" if 0 < receipt["deadline_unix"] < time.time() else "cancelled"
            receipt.update(status="cleanup_failed" if cleanup == "failed" else status, cleanup=cleanup, finished_at=now())
            receipt["limitations"].extend(x for x in getattr(client, "limitations", []) if x not in receipt["limitations"])
            receipt["limitations"].append("Recovered after the previous supervisor exited.")
            save_record(directory, receipt, rows)
    try:
        host.remove_probes()
    except Exception as exc:
        errors.append(safe_text(str(exc), 500))
    if data:
        for engine in selected_engines(data["engine"]):
            directory = host.state / "runs" / data["run"] / engine
            if not (directory / "receipt.json").is_file():
                receipt = new_receipt(data, engine, host.pins, host.values.get("LIVE_LLM_MODEL", ""),
                                      not_started="The previous supervisor exited before this engine started.")
                save_record(directory, receipt, [])
        receipts, rows = private_records(data, host.state, complete=False)
        if "assignment" in data and not errors:
            from live_assignments import aggregate, history
            receipts, rows, _ = aggregate(parent, host.state, history(parent, host.state))
            data = parent
        publish_engine_records(data, receipts, rows)
    if errors:
        raise RuntimeError("orphan cleanup failed: " + "; ".join(errors))


def publish_engine_records(data, receipts, observations):
    for row in receipts:
        checked_publication(row, "live-engine.schema.json", "receipt")
    for row in observations:
        checked_publication(row, "live-engine.schema.json", "observation")
    mirror_json(data, "engine-runs.json", {"schema_version": "2.0", "run": data["run"], "scope_sha256": data["scope"]["sha256"] if data.get("scope") else digest(data["endpoints"]), "receipts": receipts})
    mirror_json(data, "observations.json", observations)


def execute(data, host, *, cancelled=lambda: False, monotonic=time.monotonic, wall_time=time.time, sleep=time.sleep):
    if not selected_engines(data["engine"]):
        raise ValueError("direct verification does not start an external engine")
    validate_compiled(data["scope"])
    config(values=data["live_config"])
    if data["mode"] == "verify" and not data.get("cases"):
        raise ValueError("no eligible cases for live verification")
    with host.model_access() as g:
        host.check_gateway()
        return run_engines(data, host, g, cancelled, monotonic, wall_time, sleep)


def run_engines(data, host, g, cancelled, monotonic, wall_time, sleep):
    external_cancel = cancelled
    lease = host.state / "current-run.json"
    supervised = lease.exists()
    root_run = data.get("parent_run", data["run"])
    def cancelled():
        if external_cancel():
            stop(host.state, root_run)
            return True
        return stopped(host.state, root_run)

    pins = locks()
    receipts, observations, stop_reason = [], [], None
    for engine in selected_engines(data["engine"]):
        directory = host.state / "runs" / data["run"] / engine
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        receipt_path = directory / "receipt.json"
        record_path = directory / "observations.json"
        if receipt_path.is_file():
            receipt = checked_json(receipt_path)
            checked_publication(receipt, "live-engine.schema.json", "receipt")
            if (receipt["run"] != data["run"] or receipt["engine"] != engine or receipt["input_sha256"] != digest(data)
                    or receipt["scope_sha256"] != data["scope"]["sha256"] or any(receipt[key] != pins[engine][key] for key in ("image", "revision", "version"))):
                raise ValueError("stored engine receipt belongs to different input or image")
            saved = checked_json(record_path) if record_path.is_file() else []
            if receipt["cleanup"] == "complete" and receipt["status"] not in {"prepared", "running"}:
                if digest(saved) != receipt["observations_sha256"] or len(saved) != receipt["observation_count"]:
                    raise ValueError("stored engine observations differ from receipt")
                receipts.append(receipt)
                observations.extend(saved)
                publish_engine_records(data, receipts, observations)
                continue
        else:
            reason = stop_reason or ("The run was cancelled before this engine started." if cancelled() else None)
            receipt = new_receipt(data, engine, pins, g["LIVE_LLM_MODEL"], wall_time=wall_time, not_started=reason)
            saved = []
            if reason:
                save_record(directory, receipt, [])
                receipts.append(receipt)
                publish_engine_records(data, receipts, observations)
                transition("live", data["run"], phase=engine, status="skipped")
                continue
        atomic_json(receipt_path, receipt)
        client, rows = None, saved
        resources = counters()
        closed = False
        deadline = monotonic() + (receipt["deadline_unix"] - wall_time()) if receipt["deadline_unix"] else float("inf")

        def remaining():
            if supervised and not owns_run(host.state, root_run):
                stop(host.state, root_run)
                raise InterruptedError("lost supervisor ownership")
            if cancelled():
                raise InterruptedError("live task cancelled")
            seconds = deadline - monotonic()
            if seconds <= 0:
                raise TimeoutError("live task deadline exceeded")
            return seconds

        try:
            if cancelled():
                raise InterruptedError("live task cancelled before start")
            host.disk_check(data["live_config"]["min_free_disk_gib"])
            client = host.start(engine)
            profile_id = client.configure(g)
            expected_name = "vulnops-" + data["run"] + "-" + engine
            tasks = [task for task in client.tasks() if task.get("name") == expected_name]
            if len(tasks) > 1:
                raise ValueError("multiple engine tasks claim one VulnOps run")
            if receipt["task_id"] and (not tasks or str(tasks[0]["id"]) != receipt["task_id"]):
                raise ValueError("stored task identity no longer matches the engine")
            expired = monotonic() >= deadline
            if tasks:
                receipt["task_id"] = str(tasks[0]["id"])
            if cancelled() or expired:
                receipt["status"] = "cancelled" if cancelled() else "timeout"
            else:
                client.request_budget = remaining
                remaining()
                host.firewall(data["scope"], provider=True)
                remaining()
                if not tasks:
                    try:
                        receipt["task_id"] = client.create(data, profile_id)
                    except (TransportError, TimeoutError):
                        # A lost POST response is ambiguous. Never repeat the POST.
                        host.firewall()
                        matches = [t for t in client.tasks() if t.get("name") == expected_name]
                        if len(matches) != 1:
                            raise ValueError("cannot reconcile original task after lost create response")
                        receipt["task_id"] = str(matches[0]["id"])
                        receipt["limitations"].append("Recovered native identity after lost create response.")
                        remaining()
                        host.firewall(data["scope"], provider=True)
                if not tasks or tasks[0].get("status") not in TERMINAL:
                    if engine == "artex":
                        host.record_traffic(receipt["task_id"])
                    if tasks:
                        client.control(receipt["task_id"], "resume")
                receipt["status"] = "running"
            atomic_json(receipt_path, receipt)
            if receipt["status"] == "running":
                transition("live", data["run"], phase=engine, status="running")
            # ARTEX creates its fingerprint request asynchronously and gives
            # it four seconds. The usual five-second poll would miss that GET.
            fingerprint_until = monotonic() + 4 if engine == "artex" else 0
            while receipt["status"] == "running":
                if cancelled():
                    receipt["status"] = "cancelled"
                    break
                if monotonic() >= deadline:
                    receipt["status"] = "timeout"
                    break
                try:
                    if engine == "artex":
                        client.pin_declared_targets(receipt["task_id"], data)
                        remaining()
                    task = client.task(receipt["task_id"])
                except (TransportError, TimeoutError):
                    remaining()
                    if not host.is_running(engine):
                        stop(host.state, root_run)
                        raise RuntimeError("native owner lost during status reconciliation")
                    message = "Status unavailable. Rechecked the same native task."
                    if message not in receipt["limitations"]:
                        receipt["limitations"].append(message)
                        atomic_json(receipt_path, receipt)
                    sleep(data["live_config"]["poll_seconds"])
                    continue
                if str(task.get("id", receipt["task_id"])) != receipt["task_id"] or task.get("name", expected_name) != expected_name:
                    stop(host.state, root_run)
                    raise RuntimeError("native task ownership changed")
                remaining()
                status = task.get("status")
                if status in TERMINAL:
                    receipt["status"] = terminal_status(status)
                    if receipt["status"] == "failed":
                        receipt["limitations"].append("Engine task closed with status " + str(status))
                    break
                if status == "paused" or task.get("paused") is True:
                    receipt["status"] = "failed"
                    receipt["limitations"].append("Engine paused; any pending native permission remains unapproved.")
                    break
                if engine == "artex":
                    reason = attend(client, task, data)
                    if reason:
                        receipt["status"] = "failed"
                        receipt["limitations"].append(reason)
                        break
                delay = 1 if monotonic() < fingerprint_until else data["live_config"]["poll_seconds"]
                sleep(min(delay, max(0, deadline - monotonic())))
            host.firewall()
            closed = True
            client.request_budget = None
            if receipt["task_id"]:
                client.pause(receipt["task_id"])
                rows = client.collect(receipt["task_id"])
        except Exception as exc:
            receipt["status"] = "cancelled" if cancelled() else "timeout" if monotonic() >= deadline else "failed"
            if client:
                client.request_budget = None
            receipt["limitations"].append(safe_text(str(exc), 800))
            try:
                host.firewall()
                closed = True
            except Exception as firewall_error:
                receipt["limitations"].append("Egress closure failed: " + safe_text(str(firewall_error), 400))
            if closed and client and receipt["task_id"]:
                try:
                    client.pause(receipt["task_id"])
                    rows = client.collect(receipt["task_id"])
                except Exception as collect_error:
                    receipt["limitations"].append("Collection incomplete: " + safe_text(str(collect_error), 500))
        finally:
            if client:
                if closed and receipt["task_id"]:
                    try:
                        receipt["usage"] = {key: value for key, value in client.usage(receipt["task_id"]).items()
                                            if type(value) in {int, float}}
                    except Exception as exc:
                        receipt["limitations"].append("Usage unavailable: " + safe_text(str(exc), 300))
                if getattr(client, "native_diagnostics", None):
                    receipt["native_diagnostics"] = client.native_diagnostics
                if getattr(client, "native_coverage", None) is not None:
                    receipt["native_coverage"] = client.native_coverage
                receipt["limitations"].extend(x for x in getattr(client, "limitations", []) if x not in receipt["limitations"])
            try:
                host.cleanup(engine, client, receipt["task_id"])
                receipt["cleanup"] = "complete"
            except Exception as exc:
                receipt["cleanup"] = "failed"
                receipt["status"] = "cleanup_failed"
                receipt["limitations"].append(safe_text(str(exc), 800))
            receipt["finished_at"] = now()
            receipt["supervisor_resources"] = supervisor_cost(resources)
            save_record(directory, receipt, rows)
            receipts.append(receipt)
            observations.extend(rows)
            publish_engine_records(data, receipts, observations)
            transition("live", data["run"], phase=engine, status=receipt["status"])
        if receipt["cleanup"] != "complete":
            stop_reason = "The previous engine did not complete cleanup. This engine was not started."
    return {"run": data["run"], "engines": [{"engine": r["engine"], "status": r["status"], "observations": r["observation_count"]} for r in receipts],
            "observations": str(Path(data["workspace"]) / "observations.json")}


def cancel_run(run, state=STATE, *, wait_seconds=30):
    path = Path(state) / "current-run.json"
    stop(state, run)
    if not path.is_file():
        return False
    lease = checked_json(path)
    if lease.get("run") != run:
        raise RuntimeError("another live run owns the supervisor")
    if owner_alive(lease):
        os.kill(lease["pid"], signal.SIGTERM)
        deadline = time.monotonic() + wait_seconds
        while owner_alive(lease) and time.monotonic() < deadline:
            time.sleep(0.2)
        if owner_alive(lease):
            os.kill(lease["pid"], signal.SIGKILL)
            deadline = time.monotonic() + 5
            while owner_alive(lease) and time.monotonic() < deadline:
                time.sleep(0.05)
            if owner_alive(lease):
                raise RuntimeError("the live supervisor did not exit after cancellation")
    return True
