"""Best-effort metadata handoff for canonical workflow publishers."""
import hashlib
import json
import os
import stat
import sys
import time
import uuid

FIFO = "/var/db/vulnops-log-input/events" if sys.platform == "darwin" else "/var/run/vulnops-log/events"
_session = None
_sequence = 0
_missed = 0


def emit(event, **fields):
    global _session, _sequence, _missed
    capture = os.environ.get("VULNOPS_LOG_SESSION")
    if not capture:
        return
    if _session is None:
        _session = str(uuid.uuid4())
    _sequence += 1
    record = dict(capture=capture, session=_session, seq=_sequence, role="harness",
                  event=event, time=time.time_ns() // 1_000_000)
    record.update({k: v for k, v in fields.items() if v is not None})
    if _missed:
        record["missed"] = _missed
    try:
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        if len(data) > 512:
            raise ValueError("oversized workflow event")
        fd = os.open(FIFO, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode) or os.write(fd, data) != len(data):
                raise ValueError("invalid workflow log FIFO")
        finally:
            os.close(fd)
        _missed = 0
    except (OSError, ValueError):
        _missed += 1
        if event == "launcher_start":
            # A full stderr pipe must never hold the launcher. The service manager
            # reports host-side health even when this notification cannot be sent.
            try:
                if stat.S_ISFIFO(os.fstat(2).st_mode) or os.isatty(2):
                    fd = os.open("/dev/stderr", os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY)
                    try:
                        if not os.get_blocking(fd):
                            os.write(fd, b"[workflow-log] local collector unavailable\n")
                    finally:
                        os.close(fd)
            except OSError:
                pass


def transition(workflow, run_id, **fields):
    if os.environ.get("VULNOPS_LOG_SESSION"):
        execution = hashlib.sha256(str(run_id).encode()).hexdigest()
        emit("workflow_transition", workflow=workflow, execution=execution, **fields)


def log_publication(workflow, run_id, phase, artifact_ref):
    if os.environ.get("VULNOPS_LOG_SESSION"):
        emit("artifact_published", workflow=workflow, phase=phase,
             execution=hashlib.sha256(str(run_id).encode()).hexdigest(),
             artifact=hashlib.sha256(str(artifact_ref).encode()).hexdigest())


if __name__ == "__main__":
    emit(sys.argv[1], exit_code=int(sys.argv[2]) if len(sys.argv) > 2 else None)
