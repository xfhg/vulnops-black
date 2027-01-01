"""Receipt-driven, single-owner execution of external live engines."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import signal
import time

from live_artex import attend
from live_artex_accounts import load_accounts
from live_artex_evidence import collect_artex_evidence
import live_artex_profile
import live_cleanup
from live_api import TaskCreateRejected, TaskMismatch, TransportError, owned_task, require_identity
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
    if mode == "verify":
        from live_investigation import check_version
        check_version(data, expected.parent)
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
    return (isinstance(lease, dict) and type(lease.get("pid")) is int and lease["pid"] > 1
            and bool(lease.get("start_ticks")) and process_start(lease["pid"]) == lease["start_ticks"])


def owns_run(state, run):
    """Check the live process identity before opening access and while probes run."""
    try:
        lease = checked_json(Path(state) / "current-run.json")
        return (isinstance(lease, dict) and lease.get("run") == run
                and lease.get("pid") == os.getpid() and owner_alive(lease))
    except (OSError, ValueError, TypeError):
        return False


class OwnerBusy(RuntimeError):
    pass


@contextmanager
def host_lock(state, lock_path):
    """The kernel lock is authoritative, even if the lease is missing or damaged."""
    state, lock_path = Path(state), Path(lock_path)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise OwnerBusy("live engine is busy") from None
        yield


@contextmanager
def ownership(data, state=STATE, lock_path=LOCK, *, recover=None, lease_seconds=None):
    state = Path(state)
    with host_lock(state, lock_path):
        current_path = state / "current-run.json"
        previous = checked_json(current_path) if current_path.is_file() else None
        if previous and owner_alive(previous):
            raise RuntimeError("live engine is busy with an active owner")
        if previous and not recover and state == STATE:
            raise RuntimeError("recover the previous supervisor before maintenance")
        if recover:
            recover(previous)
        if live_cleanup.pending(state) is not None:
            raise RuntimeError("live cleanup still pending")
        # Live work is owned by a process identity, independent of elapsed time.
        lease = {"run": data["run"], "pid": os.getpid(), "start_ticks": process_start(os.getpid()),
                 "deadline": time.time() + lease_seconds if lease_seconds else 0,
                 "input": data.get("input", ""), "started_at": now()}
        atomic_json(state / "current-run.json", lease)
        try:
            yield
        finally:
            if current_path.exists() and checked_json(current_path) == lease:
                current_path.unlink()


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


def check_receipt(data, engine, receipt, pins):
    checked_publication(receipt, "live-engine.schema.json", "receipt")
    if (receipt["run"] != data["run"] or receipt["engine"] != engine or receipt["input_sha256"] != digest(data)
            or receipt["scope_sha256"] != data["scope"]["sha256"]
            or any(receipt[key] != pins[engine][key] for key in ("image", "revision", "version"))):
        raise TaskMismatch("stored engine receipt belongs to different input or image")


def confirm_task(client, receipt):
    engine, run, tid = receipt["engine"], receipt["run"], receipt["task_id"]
    if not isinstance(tid, str) or not tid:
        raise TaskMismatch("missing native task identifier")
    if engine == "strix":
        if tid != run:
            raise TaskMismatch("foreign Strix task")
        return  # Local controller methods also verify the active descriptor.
    owned_task(client, engine, run, tid)


def collect_owned(client, receipt):
    tid = receipt["task_id"]
    if receipt["engine"] == "artex":
        # A retry cannot use the previous task snapshot to fill missing reads.
        discard_evidence(receipt)
    confirm_task(client, receipt)
    client.pause(tid)
    confirm_task(client, receipt)
    rows = client.collect(tid)
    evidence = collect_artex_evidence(client, tid) if receipt["engine"] == "artex" else {}
    confirm_task(client, receipt)
    if any(row["task_id"] != tid or row["engine"] != receipt["engine"] for row in rows):
        raise TaskMismatch("foreign native observations")
    receipt.update(evidence)
    return rows


def discard_evidence(receipt):
    receipt["usage"] = {}
    for key in ("artex_ledger", "artex_skills", "artex_activity", "artex_blockers",
                "artex_work", "native_diagnostics", "native_coverage"):
        receipt.pop(key, None)


def restore_artex(host, guard, client, accounts, receipt):
    """Close native grants and restore the worker, even if one of the two fails."""
    state = host.state
    try:
        if guard and guard.get("artex_grant"):
            if not accounts or accounts.fingerprint != guard["artex_grant"] or not client:
                raise RuntimeError("Cannot verify ARTEX account cleanup.")
            # A failed POST can still leave a committed task and partial credentials.
            rejected = guard.get("artex_rejected") is True
            task = owned_task(client, "artex", receipt["run"], receipt["task_id"], optional=rejected)
            if task:
                receipt["task_id"] = tid = str(task["id"])
                accounts.revoke(client, tid, require_complete=not rejected and not receipt.get("artex_roles"))
            live_cleanup.update(state, guard, artex_grant=None, artex_revoked=accounts.fingerprint)
    except TaskMismatch:
        client = None
        raise
    finally:
        if live_artex_profile.pending(state):
            if not client:
                # Never reuse a rejected task client. A fresh verified service
                # session may restore global settings, never alter that task.
                if not guard or not host.is_running("artex"):
                    raise RuntimeError("ARTEX worker restoration remains pending.")
                host.verify_service("artex")
                client = host.client("artex")
                client.login()
            live_artex_profile.restore(client, state)


def sanitized_records(receipt, rows, accounts):
    if not accounts:
        return receipt, rows
    # Redact free text before any durable record or mirror is written.
    receipt["limitations"] = accounts.redact(receipt["limitations"])
    return receipt, accounts.redact(rows)


def recover_orphans(host, previous=None):
    """Called while holding the host lock; never starts an engine."""
    host.firewall()
    pending = live_cleanup.pending(host.state)
    if pending:
        previous = pending
        if pending["operation"] == "probe":
            host.remove_probe(pending)
            live_cleanup.complete(host.state, pending)
            return
        if pending["operation"] in {"bootstrap", "export"}:
            live_cleanup.finish_engine(host, pending)
            return
        if pending["operation"] != "engine" or pending["engine"] not in ENGINES:
            raise RuntimeError("unknown pending operation")
    elif not previous:
        return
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
    if pending and (not data or data["run"] != pending["assignment"]
                    or data.get("parent_run", data["run"]) != pending["run"]):
        # Deny and physically stop only the recorded operation. Keep pending
        # until we can independently reconcile its private receipt.
        data = None
        errors.append("recovery input unavailable or assignment changed")
    for engine in ([pending["engine"]] if pending else ENGINES):
        client, task_id, receipt, rows, native_status = None, None, None, [], None
        accounts = profile_client = None
        rejected = False
        directory = host.state / "runs" / data["run"] / engine if data else None
        try:
            if directory and (directory / "receipt.json").is_file():
                candidate = checked_json(directory / "receipt.json")
                check_receipt(data, engine, candidate, host.pins)
                if candidate.get("cleanup") != "complete" or candidate["status"] in {"prepared", "running"}:
                    receipt = candidate
                    task_id = receipt.get("task_id")
            elif pending and directory:
                errors.append("missing interrupted engine receipt")
            if not pending and not receipt:
                continue
            if receipt and engine == "artex" and pending and (pending.get("artex_grant") or pending.get("artex_revoked")):
                accounts = load_accounts(host.state, data, engine, required=bool(pending.get("artex_grant")))
                if accounts and accounts.fingerprint != (pending.get("artex_grant") or pending.get("artex_revoked")):
                    accounts = None
                    raise TaskMismatch("ARTEX account grant changed during recovery")
            collecting = receipt and receipt["status"] in {"running", "prepared"}
            repairing = engine == "artex" and (accounts or live_artex_profile.pending(host.state))
            if receipt and (collecting or repairing) and host.is_running(engine):
                if pending and engine in {"artex", "antifox"}:
                    host.verify_service(engine)
                client = host.client(engine)
                client.authenticate()
                if engine == "artex":
                    profile_client = client
                    client.private_assignment = bool(accounts or receipt.get("artex_roles"))
                    if collecting and receipt.get("artex_roles") and not accounts:
                        raise TaskMismatch("cannot recover native records without the original accounts")
            if collecting and client:
                task = owned_task(client, engine, data["run"], task_id)
                task_id = receipt["task_id"] = str(task["id"])
                rows = collect_owned(client, receipt)
                usage = client.usage(task_id)
                confirm_task(client, receipt)
                receipt["usage"] = {k: v for k, v in usage.items() if type(v) in {int, float}}
                native_status = task.get("status")
        except Exception as exc:
            if not receipt:
                errors.append(safe_text(str(exc), 400))
            else:
                receipt["limitations"].append("Orphan recovery collection: " + safe_text(str(exc), 400))
                if isinstance(exc, TaskMismatch):
                    rejected = True
                    profile_client = None
                    rows = []
                    discard_evidence(receipt)
            client, task_id = None, None
        try:
            try:
                if engine == "artex" and (pending or receipt):
                    restore_artex(host, pending, profile_client, accounts, receipt)
            finally:
                host.cleanup(engine)
            if host.is_running(engine):
                raise RuntimeError("live engine still running after recovery")
            if accounts:
                accounts.remove()
            cleanup = "complete"
        except Exception as exc:
            cleanup = "failed"
            errors.append(safe_text(str(exc), 500))
        if receipt:
            if not rejected and not rows and (directory / "observations.json").is_file():
                saved = checked_json(directory / "observations.json")
                if digest(saved) == receipt["observations_sha256"] and len(saved) == receipt["observation_count"]:
                    rows = saved
                elif pending and receipt["status"] in {"running", "prepared"} and not receipt["observation_count"]:
                    # Interrupted between observations and receipt. Preserve the
                    # uncommitted bytes separately and award no evidence credit.
                    path = directory / "observations.json"
                    archive = directory / ("uncommitted-" + digest(saved) + ".json")
                    if not archive.exists():
                        os.link(path, archive)
                    receipt["limitations"].append("Uncommitted observations retained for review.")
                else:
                    raise ValueError("stored observations differ from interrupted receipt")
            status = terminal_status(native_status) if native_status in TERMINAL else "timeout" if 0 < receipt["deadline_unix"] < time.time() else "cancelled"
            if receipt["status"] in {"running", "prepared"}:
                receipt.update(status="cleanup_failed" if cleanup == "failed" else status, finished_at=now())
            receipt["cleanup"] = cleanup
            receipt["limitations"].extend(x for x in getattr(client, "limitations", []) if x not in receipt["limitations"])
            receipt["limitations"].append("Supervisor recovery cleanup: " + cleanup + ".")
            receipt, rows = sanitized_records(receipt, rows, accounts)
            save_record(directory, receipt, rows)
    if not pending and previous and previous.get("run"):
        try:
            host.remove_probes(previous["run"])
        except Exception as exc:
            errors.append(safe_text(str(exc), 500))
    if data and not errors:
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
    if pending:
        live_cleanup.complete(host.state, pending)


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
    if live_cleanup.pending(host.state):
        raise RuntimeError("restore containment before starting an engine")
    with host.model_access(artex=data["engine"] == "artex") as g:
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
        resuming = receipt_path.is_file()
        if resuming:
            receipt = checked_json(receipt_path)
            check_receipt(data, engine, receipt, pins)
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
        client, rows, guard = None, saved, None
        accounts = profile_client = None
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
            if accounts:
                seconds = min(seconds, accounts.expires_at - time.time())
                if seconds <= 0:
                    raise TimeoutError("Synthetic ARTEX accounts expired.")
            return seconds

        try:
            if cancelled():
                raise InterruptedError("live task cancelled before start")
            host.disk_check(data["live_config"]["min_free_disk_gib"])
            guard = live_cleanup.begin(host, data, "engine", engine=engine)
            accounts = load_accounts(host.state, data, engine, required=bool(receipt.get("artex_roles")))
            if accounts:
                accounts.check()
                if receipt["task_id"]:
                    raise ValueError("An account-assisted task needs a fresh assignment after interruption.")
            remaining()
            client = host.start(engine, cancelled=cancelled, guard=guard)
            live_cleanup.update(host.state, guard, phase="running")
            remaining()
            profile_id = client.configure(g)
            if engine == "artex":
                profile_client = client
                client.private_assignment = bool(accounts)
                receipt["artex_profile"] = client.prepare_profile(
                    host.state, api_security=data["live_config"].get("artex_api_security", False))
                if data["mode"] == "discover" and data["engine"] == "artex":
                    receipt["artex_profile"]["planner_guidance"] = data["live_config"].get(
                        "artex_planner_guidance", "baseline")
                if not accounts:
                    receipt["artex_roles"] = []
                atomic_json(receipt_path, receipt)
            task = owned_task(client, engine, data["run"], receipt["task_id"], optional=True)
            if task and not resuming:
                raise TaskMismatch("native task predates this receipt")
            expired = monotonic() >= deadline
            if task:
                receipt["task_id"] = str(task["id"])
            if cancelled() or expired:
                receipt["status"] = "cancelled" if cancelled() else "timeout"
            else:
                client.request_budget = remaining
                remaining()
                if accounts:
                    if task:
                        raise TaskMismatch("existing native task cannot receive a new account grant")
                    accounts.check()
                host.firewall(data["scope"], provider=True)
                remaining()
                if not task:
                    def arm_grant():
                        # The HTTP client calls this only after local validation and
                        # request budgeting. Recheck approval on an auth retry.
                        accounts.check()
                        if not guard.get("artex_grant"):
                            live_cleanup.update(host.state, guard, artex_grant=accounts.fingerprint)

                    try:
                        receipt["task_id"] = (client.create_with_accounts(data, profile_id, accounts, before_send=arm_grant)
                                              if accounts else client.create(data, profile_id))
                    except TaskCreateRejected:
                        if accounts:
                            live_cleanup.update(host.state, guard, artex_rejected=True)
                        raise
                    except (TransportError, TimeoutError):
                        if accounts and not guard.get("artex_grant"):
                            raise
                        host.firewall()
                        matched = owned_task(client, engine, data["run"])
                        receipt["task_id"] = str(matched["id"])
                        receipt["limitations"].append("Recovered native identity after lost create response.")
                        remaining()
                        if accounts:
                            accounts.verify(client, receipt["task_id"])
                        host.firewall(data["scope"], provider=True)
                    else:
                        if accounts:
                            accounts.verify(client, receipt["task_id"])
                    if accounts:
                        receipt["artex_roles"] = accounts.roles
                if not task or task.get("status") not in TERMINAL:
                    confirm_task(client, receipt)
                    if engine == "artex":
                        host.record_traffic(receipt["task_id"])
                    if task:
                        remaining()
                        confirm_task(client, receipt)
                        client.control(receipt["task_id"], "resume")
                receipt["status"] = "running"
            atomic_json(receipt_path, receipt)
            if receipt["status"] == "running":
                transition("live", data["run"], phase=engine, status="running")
            # ARTEX creates its fingerprint request asynchronously and gives
            # it four seconds. The usual five-second poll would miss that GET.
            fingerprint_until = monotonic() + 4 if engine == "artex" else 0
            while receipt["status"] == "running":
                if accounts:
                    accounts.check()
                if cancelled():
                    receipt["status"] = "cancelled"
                    break
                if monotonic() >= deadline:
                    receipt["status"] = "timeout"
                    break
                try:
                    task = client.task(receipt["task_id"])
                    if engine != "strix":
                        require_identity(task, engine, data["run"], receipt["task_id"])
                    if engine == "artex":
                        remaining()
                        client.pin_declared_targets(receipt["task_id"], data)
                except (TransportError, TimeoutError):
                    remaining()
                    if not host.is_running(engine):
                        stop(host.state, root_run)
                        raise RuntimeError("native owner lost during status reconciliation")
                    message = "Status unavailable. Rechecked the same native task."
                    if message not in receipt["limitations"]:
                        receipt["limitations"].append(message)
                        atomic_json(receipt_path, receipt)
                    sleep(min(data["live_config"]["poll_seconds"], remaining()))
                    continue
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
                sleep(min(delay, remaining()))
            host.firewall()
            closed = True
            client.request_budget = None
        except Exception as exc:
            if client:
                client.request_budget = None
            if isinstance(exc, TaskMismatch):
                stop(host.state, root_run)
                client = profile_client = None
                discard_evidence(receipt)
                rows = []
            receipt["status"] = "cancelled" if cancelled() else "timeout" if monotonic() >= deadline else "failed"
            receipt["limitations"].append(safe_text(str(exc), 800))
            try:
                host.firewall()
                closed = True
            except Exception as firewall_error:
                receipt["limitations"].append("Egress closure failed: " + safe_text(str(firewall_error), 400))
        finally:
            if closed and client and receipt["task_id"]:
                try:
                    rows = collect_owned(client, receipt)
                    usage = client.usage(receipt["task_id"])
                    confirm_task(client, receipt)
                    receipt["usage"] = {key: value for key, value in usage.items() if type(value) in {int, float}}
                except Exception as exc:
                    receipt["limitations"].append("Collection incomplete: " + safe_text(str(exc), 500))
                    if isinstance(exc, TaskMismatch):
                        stop(host.state, root_run)
                        receipt["status"] = "cancelled"
                        discard_evidence(receipt)
                        rows, client, profile_client = [], None, None
                    elif receipt["status"] == "completed" and not rows:
                        receipt["status"] = "failed"
            if client:
                if getattr(client, "native_diagnostics", None):
                    receipt["native_diagnostics"] = client.native_diagnostics
                if getattr(client, "native_coverage", None) is not None:
                    receipt["native_coverage"] = client.native_coverage
                receipt["limitations"].extend(x for x in getattr(client, "limitations", []) if x not in receipt["limitations"])
            try:
                try:
                    if guard and engine == "artex":
                        restore_artex(host, guard, profile_client, accounts, receipt)
                finally:
                    if guard:
                        live_cleanup.finish_engine(host, guard, client if engine == "strix" else None, release=False)
                if accounts:
                    accounts.remove()
                receipt["cleanup"] = "complete"
            except Exception as exc:
                receipt["cleanup"] = "failed"
                receipt["status"] = "cleanup_failed"
                receipt["limitations"].append(safe_text(str(exc), 800))
            receipt["finished_at"] = now()
            receipt["supervisor_resources"] = supervisor_cost(resources)
            receipt, rows = sanitized_records(receipt, rows, accounts)
            save_record(directory, receipt, rows)
            receipts.append(receipt)
            observations.extend(rows)
            publish_engine_records(data, receipts, observations)
            if guard and receipt["cleanup"] == "complete":
                # Keep the durable operation until the terminal receipt and its
                # observations have both been committed, even after shutdown.
                live_cleanup.complete(host.state, guard)
            transition("live", data["run"], phase=engine, status=receipt["status"])
        if guard is None:
            stop_reason = "Preflight did not establish safe ownership. This engine was not started."
        elif receipt["cleanup"] != "complete":
            stop_reason = "The previous engine did not complete cleanup. This engine was not started."
    return {"run": data["run"], "engines": [{"engine": r["engine"], "status": r["status"], "observations": r["observation_count"]} for r in receipts],
            "observations": str(Path(data["workspace"]) / "observations.json")}


def signal_owner(lease, sig):
    # Pin the PID before checking its start time so a replacement never receives the signal.
    try:
        fd = os.pidfd_open(lease["pid"])
    except ProcessLookupError:
        return
    try:
        if owner_alive(lease):
            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                pass
    finally:
        os.close(fd)


def cancel_run(run, state=STATE, *, wait_seconds=30):
    path = Path(state) / "current-run.json"
    component(run)
    if not path.is_file():
        stop(state, run)
        return False
    lease = checked_json(path)
    if not isinstance(lease, dict) or lease.get("run") != run:
        raise RuntimeError("another live run owns the supervisor")
    marker_error = None
    try:
        stop(state, run)
    except (OSError, ValueError) as exc:
        # A full filesystem must not disable the physical stop.
        marker_error = exc
    if owner_alive(lease):
        signal_owner(lease, signal.SIGTERM)
        deadline = time.monotonic() + wait_seconds
        while owner_alive(lease) and time.monotonic() < deadline:
            time.sleep(0.2)
        if owner_alive(lease):
            signal_owner(lease, signal.SIGKILL)
            deadline = time.monotonic() + 5
            while owner_alive(lease) and time.monotonic() < deadline:
                time.sleep(0.05)
            if owner_alive(lease):
                raise RuntimeError("the live supervisor did not exit after cancellation")
    if marker_error:
        raise marker_error
    return True
