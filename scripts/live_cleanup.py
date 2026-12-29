"""Durable intent under the live host lock. A process lease is not a cleanup receipt."""
from __future__ import annotations

import json
import os
from pathlib import Path
from uuid import uuid4

from live_contract import checked_json

PENDING = "cleanup-pending.json"


def pending(state):
    path = Path(state) / PENDING
    if not path.exists() and not path.is_symlink():
        return None
    value = checked_json(path)
    if (not isinstance(value, dict) or not value.get("id") or not value.get("run")
            or path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077):
        raise RuntimeError("invalid pending cleanup record")
    return value


def sync_directory(state):
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def persist(state, record):
    path = Path(state) / PENDING
    temp = path.with_name("." + uuid4().hex)
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(record, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(path)
    sync_directory(state)


def begin(host, data, operation, *, engine=None, probe=None):
    if (host.state.is_symlink() or host.state.stat().st_uid != os.geteuid()
            or host.state.stat().st_mode & 0o022):
        raise RuntimeError("unsafe live cleanup state")
    if pending(host.state) is not None:
        raise RuntimeError("restore containment before starting new work")
    record = {"id": uuid4().hex, "operation": operation, "phase": "starting",
              "run": data.get("parent_run", data["run"]), "assignment": data["run"],
              "input": data.get("input", ""), "engine": engine, "probe": probe,
              "network": host.network_id}
    persist(host.state, record)
    return record


def update(state, record, **changes):
    if pending(state) != record:
        raise RuntimeError("live cleanup owner changed")
    record.update(changes)
    persist(state, record)


def complete(state, record):
    if not record or pending(state) != record:
        raise RuntimeError("live cleanup owner changed")
    (Path(state) / PENDING).unlink()
    sync_directory(state)


def finish_engine(host, record, client=None, task_id=None, *, release=True):
    engine = record["engine"]
    try:
        host.cleanup(engine, client, task_id)
        if host.is_running(engine):
            raise RuntimeError("live engine still running")
    except Exception:
        update(host.state, record, phase="cleanup_failed")
        raise
    if release:
        complete(host.state, record)
