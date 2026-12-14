#!/usr/bin/env python3
"""Host-owned FIFO collector and WORM uploader. Install outside the audit workspace."""
import argparse
import array
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
import uuid

CAPTURE = re.compile(r"(?:audit|advantage|remediation)-\d{8}T\d{6}Z-([1-9]\d{0,9})-\d{1,12}", re.ASCII)
SESSION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
PHASES = set("remediation baseline planning investigation handoff recon tool-collection sast campaign-planning intrusion gap-exploration synthesis final-verification report artex antifox decepticon replay".split())
TASKS = set("Recon ToolCollection ThreatHunter SASTLead CampaignPlanning Intrusion GapExploration Synthesis FinalVerification Report".split())
STATUS = set("initialized incomplete complete pending running ok degraded failed skipped shallow completed cancelled timeout cleanup_failed".split())
NUMBERS = set("seq time missed turn input output cacheRead cacheWrite totalTokens attempt exit_code".split())
ENUMS = {
    "workflow": {"audit", "advantage", "remediation", "live"}, "phase": PHASES, "task": TASKS,
    "role": {"controller", "worker", "harness"}, "status": STATUS, "task_status": STATUS,
    "stop": {"stop", "length", "toolUse", "error", "aborted"},
    "tool": set("read write edit bash grep glob lsp task wait yield todo ast_grep other".split()),
}
FIELDS = {
    "launcher_start": (), "launcher_exit": ("exit_code",), "session_start": ("agent",), "session_shutdown": (),
    "turn_start": ("turn",), "turn_end": "turn stop input output cacheRead cacheWrite totalTokens".split(),
    "tool_call": ("tool", "call"), "tool_execution_end": ("tool", "call", "status"),
    "worker_lifecycle": ("call", "agent", "status"),
    "artifact_published": ("workflow", "execution", "phase", "artifact"),
    "workflow_transition": "workflow execution phase task agent status task_status attempt published".split(),
}
COMMON = {"capture", "session", "seq", "event", "role", "time"}


def decode(line):
    """The FIFO is untrusted. Accept only bounded metadata before persisting any bytes."""
    if len(line) > 512:
        raise ValueError("size")
    row = json.loads(line)
    if not isinstance(row, dict) or not COMMON <= row.keys():
        raise ValueError("shape")
    event = row["event"]
    if event not in FIELDS or row.keys() - COMMON - {"missed"} - set(FIELDS[event]):
        raise ValueError("event")
    if not CAPTURE.fullmatch(row["capture"]) or not SESSION.fullmatch(row["session"]):
        raise ValueError("identity")
    if (event.startswith("launcher_") or event in {"workflow_transition", "artifact_published"}) != (row["role"] == "harness"):
        raise ValueError("role")
    for key, value in row.items():
        if key in ENUMS and value not in ENUMS[key]:
            raise ValueError("enum")
        if key in NUMBERS and (type(value) is not int or not 0 <= value < 2**53):
            raise ValueError("number")
    if ("published" in row and type(row["published"]) is not bool or
            any(key in row and not re.fullmatch("[0-9a-f]{64}", row[key]) for key in ("execution", "artifact", "call", "agent"))):
        raise ValueError("publication")
    return row


def canonical(row):
    return (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode()


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def checkpoint(path, number):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as stream:
        stream.write(str(number))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


class S3:
    def __init__(self, aws, destination):
        self.aws = str(aws)
        self.destination = destination
        self.bucket = None

    def call(self, *args):
        # The service manager launches a dedicated OS user. Never inherit audit
        # HOME, AWS/profile/endpoint settings, Python paths, or the harness PATH.
        env = {"PATH": "/usr/bin:/bin", "AWS_CONFIG_FILE": "/etc/vulnops/aws-config",
               "AWS_SHARED_CREDENTIALS_FILE": "/etc/vulnops/aws-credentials",
               "AWS_PAGER": "", "AWS_MAX_ATTEMPTS": "1", "LC_ALL": "C"}
        return subprocess.run([self.aws, "s3api", *args, "--output", "json"], cwd="/", env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=40)

    def prepare(self):
        dest = self.destination.read_text().strip()
        match = re.fullmatch(r"s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/([a-zA-Z0-9._/-]*))?", dest)
        if not match:
            raise ValueError("invalid host S3 destination")
        bucket, prefix = match.groups()
        result = self.call("get-object-lock-configuration", "--bucket", bucket)
        if result.returncode:
            raise RuntimeError("cannot check S3 Object Lock")
        config = json.loads(result.stdout)["ObjectLockConfiguration"]
        if config.get("ObjectLockEnabled") != "Enabled" or not config.get("Rule", {}).get("DefaultRetention"):
            raise ValueError("bucket lacks default WORM retention")
        self.bucket, self.prefix = bucket, (prefix or "").strip("/")

    def put(self, key, body, content_type):
        if self.bucket is None:
            self.prepare()
        digest = hashlib.sha256()
        with body.open("rb") as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        checksum = base64.b64encode(digest.digest()).decode()
        key = "/".join(filter(None, (self.prefix, key)))
        dest = ("--bucket", self.bucket, "--key", key)
        result = self.call("put-object", *dest, "--body", str(body), "--if-none-match", "*",
                           "--checksum-algorithm", "SHA256", "--checksum-sha256", checksum, "--content-type", content_type)
        if result.returncode == 0:
            return
        if b"(PreconditionFailed)" in result.stderr or b"(412)" in result.stderr:
            head = self.call("head-object", *dest, "--checksum-mode", "ENABLED")
            if head.returncode == 0:
                stored = json.loads(head.stdout).get("ChecksumSHA256")
                if stored == checksum:
                    return
                if stored:
                    raise ContentConflict("immutable object has different content")
        raise RuntimeError("conditional S3 delivery failed")

    def has_final(self, key):
        if self.bucket is None:
            self.prepare()
        key = "/".join(filter(None, (self.prefix, key)))
        result = self.call("list-objects-v2", "--bucket", self.bucket, "--prefix", key,
                           "--max-keys", "1", "--no-paginate")
        if result.returncode:
            raise RuntimeError("cannot check completed capture")
        return any(item["Key"] == key for item in json.loads(result.stdout).get("Contents", []))


class ContentConflict(Exception):
    pass


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OverflowError):
        return False


def local_record(capture, event, **fields):
    return dict(capture=capture, session=str(uuid.uuid4()), seq=1, role="collector",
                event=event, time=time.time_ns() // 1_000_000, **fields)


def append(path, row):
    created = not path.exists()
    if created:
        path.with_suffix(".offset").unlink(missing_ok=True)
    with path.open("ab", buffering=0) as stream:
        data = canonical(row)
        if stream.write(data) != len(data):
            raise OSError("incomplete spool append")
        os.fsync(stream.fileno())
    if created:
        sync_directory(path.parent)


def repair_tail(path):
    with path.open("rb+") as stream:
        length = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, length - 1024))
        tail = stream.read()
        if tail.endswith(b"\n"):
            return json.loads(tail.splitlines()[-1])["event"]
        stream.truncate(length - len(tail) + tail.rfind(b"\n") + 1)
    append(path, local_record(path.stem, "coverage_gap"))
    return "coverage_gap"


def record_pending_gap(path, losses):
    if path.stem in losses:
        if path.exists():
            repair_tail(path)
        count = losses[path.stem]
        record = local_record(path.stem, "coverage_gap", missed=count) if count else local_record(path.stem, "coverage_uncertain")
        append(path, record)
        del losses[path.stem]


def upload_events(path, sink, cursor_file, offset):
    with path.open("rb") as stream:
        stream.seek(offset)
        delivered = offset
        try:
            for _ in range(32):
                line = stream.readline(1024)
                if not line or not line.endswith(b"\n"):
                    break
                key = f"{path.stem}/events/{hashlib.sha256(line).hexdigest()}.json"
                with tempfile.NamedTemporaryFile(dir=path.parent) as body:
                    body.write(line)
                    body.flush()
                    sink.put(key, Path(body.name), "application/json")
                delivered = stream.tell()
            else:
                return True
        finally:
            if delivered != offset:
                checkpoint(cursor_file, delivered)
    return False


def upload_batch(path, sink):
    cursor_file = path.with_suffix(".offset")
    offset = int(cursor_file.read_text()) if cursor_file.exists() else 0
    final_key = f"{path.stem}/session.jsonl"
    # The existing final object is the closure record, including after a service restart.
    already_delivered = offset == 0 and sink.has_final(final_key)
    if not already_delivered and upload_events(path, sink, cursor_file, offset):
        return True
    if path.suffix == ".closed":
        sink.put(final_key, path, "application/x-ndjson")
        cursor_file.unlink(missing_ok=True)
        path.unlink()
        sync_directory(path.parent)
    return False


def upload_loop(spool, sink, wake, stop):
    retries = {}
    while not stop.is_set():
        for path in sorted((*spool.glob("*.closed"), *spool.glob("*.open"))):
            retry_at, delay = retries.get(path.stem, (0, 1))
            if time.monotonic() < retry_at:
                continue
            try:
                if upload_batch(path, sink):
                    wake.set()
                retries.pop(path.stem, None)
            except ContentConflict:
                # A reused capture ID cannot replace an earlier immutable final object.
                # Retain this spool for inspection and let other captures progress.
                if path.suffix == ".closed":
                    path.with_suffix(".offset").unlink(missing_ok=True)
                    path.rename(spool / f"{path.stem}.{uuid.uuid4().hex}.conflict")
                    sync_directory(spool)
                print("[workflow-log] immutable object checksum conflict", file=sys.stderr)
            except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                if isinstance(exc, FileNotFoundError) and not path.exists():
                    continue  # Intake renamed the active spool while this batch was starting.
                print(f"[workflow-log] upload pending ({type(exc).__name__}); retry in {delay}s", file=sys.stderr)
                retries[path.stem] = (time.monotonic() + delay, min(60, delay * 2))
        wake.wait(1)
        wake.clear()


def collect(fifo, spool, sink):
    spool.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = (spool / ".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    fifo.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    try:
        os.mkfifo(fifo, 0o620)
    except FileExistsError:
        if not stat.S_ISFIFO(fifo.lstat().st_mode):
            raise ValueError("unsafe host FIFO")
    fifo.chmod(0o620)
    # Hold a writer so poll never spins on EOF between short-lived producers.
    fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    last = {}
    losses = {}
    for path in spool.glob("*.open"):
        last[path.stem] = None
        try:
            last[path.stem] = repair_tail(path)
            if last[path.stem] != "launcher_exit":
                append(path, local_record(path.stem, "coverage_uncertain"))
        except OSError:
            # Keep collecting and retry repair when storage becomes writable.
            losses[path.stem] = 0
    wake, stop = threading.Event(), threading.Event()
    worker = threading.Thread(target=upload_loop, args=(spool, sink, wake, stop), daemon=True)
    worker.start()
    pending = b""
    discard = False
    next_check = time.monotonic()
    try:
        while True:
            readable, _, _ = select.select([fd], [], [], max(0, next_check - time.monotonic()))
            closing = []
            read_size = 65536
            if time.monotonic() >= next_check:
                next_check = time.monotonic() + 0.5
                closing = [c for c in last.keys() | losses.keys() if not alive(int(CAPTURE.fullmatch(c)[1]))]
                if closing:
                    # Include every byte already accepted when the launcher was found dead.
                    available = array.array("i", [0])
                    fcntl.ioctl(fd, termios.FIONREAD, available)
                    read_size = available[0]
                    readable = read_size > 0
            if readable:
                pending += os.read(fd, read_size)
                lines = pending.split(b"\n")
                pending = lines.pop()
                for line in lines:
                    if discard:
                        discard = False
                        continue
                    try:
                        row = decode(line)
                    except (TypeError, ValueError, UnicodeError):
                        continue
                    capture = row["capture"]
                    path = spool / (capture + ".open")
                    if capture not in last and path.with_suffix(".closed").exists():
                        continue
                    try:
                        record_pending_gap(path, losses)
                        append(path, row)
                        last[capture] = row["event"]
                        wake.set()
                    except OSError:
                        losses[capture] = losses.get(capture, 0) + 1
                        if losses[capture] == 1:
                            print("[workflow-log] spool unavailable; coverage gap", file=sys.stderr)
                if len(pending) > 512:
                    discard, pending = True, b""
            for capture in closing:
                path = spool / (capture + ".open")
                try:
                    record_pending_gap(path, losses)
                    if last.get(capture) != "launcher_exit":
                        append(path, local_record(capture, "launcher_interrupted"))
                    path.replace(path.with_suffix(".closed"))
                    last.pop(capture, None)
                    sync_directory(spool)
                    wake.set()
                except OSError:
                    continue
    finally:
        stop.set()
        wake.set()
        os.close(fd)
        lock.close()


def status(spool):
    pending = 0
    oldest = None
    missed = 0
    for path in (*spool.glob("*.closed"), *spool.glob("*.open")):
        try:
            cursor = path.with_suffix(".offset")
            offset = int(cursor.read_text()) if cursor.exists() else 0
            with path.open("rb") as f:
                for line in f:
                    if not line.endswith(b"\n"):
                        continue
                    row = json.loads(line)
                    missed += row.get("missed", 0)
                    if f.tell() > offset:
                        pending += 1
                        oldest = min(oldest or row["time"], row["time"])
        except FileNotFoundError:
            continue
    return dict(pending_events=pending, oldest_pending_seconds=(max(0, time.time() - oldest / 1000) if oldest else 0),
                known_missed_in_spool=missed)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["serve", "status"])
    p.add_argument("--spool", type=Path, default=Path("/var/lib/vulnops-log"))
    p.add_argument("--fifo", type=Path, default=Path("/var/run/vulnops-log/events"))
    p.add_argument("--destination", type=Path, default=Path("/etc/vulnops/harness-log-s3-uri"))
    p.add_argument("--aws", type=Path, default=Path("/usr/bin/aws"))
    args = p.parse_args()
    if args.command == "status":
        print(json.dumps(status(args.spool)))
    else:
        if not args.aws.is_absolute():
            p.error("AWS executable must be absolute")
        collect(args.fifo, args.spool, S3(args.aws, args.destination))


if __name__ == "__main__":
    main()
