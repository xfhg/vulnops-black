"""Run independent live probes in the host firewall's scoped network."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
from uuid import uuid4
import live_cleanup

from advantage_contract import inside
from live_contract import checked_json, operator_files, sanitized, DEFAULT_ARTIFACT_LIMIT, atomic_json, checked_publication, digest, mirror_json, public_url, safe_text, url_allowed
from live_host import command
from live_supervisor import now
from live_assignments import history

PART_SIZE = 128 * 1024


def bounded_process(argv, *, env, timeout=None, cancelled=lambda: False, pass_fds=()):
    """Drain output without writing raw proof data to disk or allowing an OOM."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True, pass_fds=pass_fds)
    output = bytearray()
    end = time.monotonic() + timeout if timeout else float("inf")
    expired = overflow = False
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        while selector.get_map() or process.poll() is None:
            if not expired and (cancelled() or time.monotonic() >= end):
                expired = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if not selector.get_map():
                time.sleep(0.1)
                continue
            for key, _ in selector.select(0.1):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                elif overflow:
                    continue
                elif len(output) + len(chunk) <= DEFAULT_ARTIFACT_LIMIT:
                    output.extend(chunk)
                else:
                    # Drain the child. Never interpret a valid JSON prefix as the entire proof.
                    overflow = True
                    output[:] = b"\x00record overflow: use separate sanitized evidence parts"
        process.wait()
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    return (124 if expired else 1 if overflow else process.returncode), bytes(output)


def scoped_process(data, host, argv, *, cwd=None, timeout=None, cancelled=lambda: False):
    workspace = Path(data["workspace"])
    cwd = inside(workspace, cwd or workspace)
    owner = workspace.stat()
    if owner.st_uid == 0:
        raise ValueError("prepare live probes as the unprivileged workstation operator")
    if cancelled():
        raise InterruptedError("live probe cancelled")
    host.disk_check(data["live_config"]["min_free_disk_gib"])
    host.firewall()
    host.verify_network()
    name = "vulnops-live-probe-" + uuid4().hex[:16]
    guard = live_cleanup.begin(host, data, "probe", probe=name)
    try:
        if cancelled():
            raise InterruptedError("live probe cancelled")
        created = command(["docker", "create", "--pull=never", "--name", name, "--network", host.network_id,
                 "--label", "com.vulnops.live.probe=true", "--label", "com.vulnops.live.operation=" + guard["id"],
                 "--label", "com.vulnops.live.run=" + data["run"], "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges:true", "--pids-limit", "16", "--memory", "64m", "--cpus", "0.25",
                 "--entrypoint", "/usr/bin/sleep", host.pins["artex-worker"]["image"], "infinity"])
        cid = created.stdout.strip()
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise RuntimeError("invalid probe identity")
        live_cleanup.update(host.state, guard, phase="created", container=cid)
        if cancelled():
            raise InterruptedError("live probe cancelled")
        host.verify_network()
        command(["docker", "start", cid])
        info, = json.loads(command(["docker", "container", "inspect", cid]).stdout)
        host.verify_attachment(info)
        pid = int(info["State"]["Pid"])
        if pid <= 0:
            raise RuntimeError("live probe network namespace did not start")
        if cancelled():
            raise InterruptedError("live probe cancelled")
        host.firewall(data["scope"], dns=True)
        current, = json.loads(command(["docker", "container", "inspect", cid]).stdout)
        host.verify_attachment(current)
        if current["State"]["Pid"] != pid or cancelled():
            raise InterruptedError("probe ownership changed or cancelled")
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
               "VULNOPS_LIVE_INPUT": data["input"]}
        if data.get("_replay_id"):
            env["VULNOPS_REPLAY_ID"] = data["_replay_id"]
        # Enter the owned network while privileged, then drop to the workspace
        # owner before creating the filesystem/PID sandbox. A root user mapping
        # here would otherwise expose the host's mode-0600 files to the probe.
        with open(info["ResolvConfPath"], "rb") as resolver:
            args = ["nsenter", "--net=/proc/" + str(pid) + "/ns/net", "--", "setpriv",
                    "--reuid", str(owner.st_uid), "--regid", str(owner.st_gid), "--init-groups", "--no-new-privs", "--",
                    "bwrap", "--die-with-parent", "--unshare-user", "--uid", "0", "--gid", "0", "--disable-userns",
                    "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--new-session", "--cap-drop", "ALL",
                    "--ro-bind", "/usr", "/usr", "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev"]
            for entry in ("/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/ca-certificates",
                          "/etc/pki", "/etc/nsswitch.conf", "/etc/ld.so.cache"):
                if Path(entry).exists():
                    args += ["--ro-bind", entry, entry]
            args += ["--perms", "0444", "--ro-bind-data", str(resolver.fileno()), "/etc/resolv.conf",
                    "--ro-bind", data["input"], data["input"],
                    "--bind", str(workspace), str(workspace), "--dir", "/tmp/vulnops-live-home", "--chdir", str(cwd),
                    "--setenv", "HOME", "/tmp/vulnops-live-home", "--setenv", "TMPDIR", "/tmp", *argv]
            return bounded_process(args, env=env, cancelled=cancelled, pass_fds=(resolver.fileno(),))
    finally:
        errors = []
        try:
            host.firewall()
        except Exception as exc:
            errors.append(safe_text(str(exc), 300))
        try:
            host.remove_probe(guard)
        except Exception as exc:
            errors.append(safe_text(str(exc), 300))
        if errors:
            live_cleanup.update(host.state, guard, phase="cleanup_failed")
            raise RuntimeError("live replay cleanup failed: " + "; ".join(errors))
        live_cleanup.complete(host.state, guard)


def direct_command(data, argv, *, cwd=None, redact=False):
    """Keep the host network, with only system tools and this probe's artifacts mounted."""
    root = Path(data["harness_root"])
    working = inside(root, root / "work/live-verification" / data["run"])
    workspace = inside(working, working / "probes")
    source = inside(working, working / "input.json")
    if data["workspace"] != str(workspace) or data["input"] != str(source):
        raise ValueError("unexpected direct probe mount")
    target = inside(workspace, cwd or workspace)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/tmp/live-home",
           "TMPDIR": "/tmp", "VULNOPS_LIVE_INPUT": str(source)}
    if data.get("_replay_id"):
        env["VULNOPS_REPLAY_ID"] = data["_replay_id"]
    args = ["bwrap", "--die-with-parent", "--unshare-user", "--uid", "0", "--gid", "0",
            "--disable-userns", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--new-session",
            "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--tmpfs", "/tmp",
            "--proc", "/proc", "--dev", "/dev", "--dir", env["HOME"]]
    for entry in ("/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/ca-certificates",
                  "/etc/pki", "/etc/nsswitch.conf", "/etc/ld.so.cache", "/etc/hosts", "/etc/resolv.conf"):
        if Path(entry).exists():
            args += ["--ro-bind", entry, entry]
    if redact:
        args += ["--ro-bind", str(root / "scripts/redact-output.py"), "/redact-output.py"]
    args += ["--ro-bind", str(source), str(source), "--bind", str(workspace), str(workspace),
             "--chdir", str(target), "--", *argv]
    return args, env


def host_process(data, host, argv, *, timeout=None, cancelled=lambda: False):
    args, env = direct_command(data, argv)
    return bounded_process(args, env=env, cancelled=cancelled)


def scope_hash(data):
    return data["scope"]["sha256"] if data.get("scope") else digest(data["endpoints"])


def helper_bytes(workspace, name):
    rel = Path(name)
    if rel.is_absolute() or rel.parts[:1] != ("helpers",):
        raise ValueError("replay helper must be a relative helpers/ path")
    path = inside(workspace, Path(workspace) / rel)
    if not path.is_file() or path.stat().st_size > DEFAULT_ARTIFACT_LIMIT:
        raise ValueError("missing or oversized replay helper")
    content = path.read_bytes()
    from artifact_policy import publication_content_error
    if publication_content_error(content.decode("utf-8"), size_limit=None):
        raise ValueError("unsanitized replay helper")
    return path, content


def evidence_parts(data, result):
    """Large details can be paged by the helper. Validate all pages before accepting the summary."""
    from artifact_policy import publication_content_error
    parts = result.pop("parts", [])
    if not isinstance(parts, list):
        raise ValueError("invalid replay parts")
    for index, entry in enumerate(parts, 1):
        with operator_files(data["harness_root"]):
            if (not isinstance(entry, dict) or set(entry) != {"index", "path", "sha256"} or entry["index"] != index
                    or not re.fullmatch(r"evidence/[A-Za-z0-9._-]+\.json", entry["path"])):
                raise ValueError("incomplete replay parts")
            path = inside(data["workspace"], Path(data["workspace"]) / entry["path"])
            value = checked_json(path)
            if digest(value) != entry["sha256"] or sanitized(value) != value or publication_content_error(value):
                raise ValueError("unsafe or changed replay part")
        yield value
    text = result.get("observation")
    if isinstance(text, str) and len(text.encode()) > PART_SIZE:
        for i in range(0, len(text), PART_SIZE // 4):
            yield {"observation_fragment": text[i:i + PART_SIZE // 4]}


def attach_witness(path, receipt):
    """Only trusted target instrumentation writes this directory, outside the probe mount."""
    try:
        if not path.exists():
            receipt["witness_error"] = "No independent role and event observation for this replay."
            return
        if (path.parent.is_symlink() or path.is_symlink() or path.stat().st_uid != os.geteuid()
                or path.stat().st_mode & 0o7777 != 0o600 or path.stat().st_nlink != 1):
            raise ValueError("unsafe observation file")
        observed = checked_publication(checked_json(path), "live-engine.schema.json", "witness")
        identity = observed["identity"]
        if (sanitized(observed) != observed or observed.get("fresh_session") is not True
                or identity["session"] != observed["session"] or identity["authority"] != observed["authority"]
                or identity["url"] not in receipt["result"]["response_urls"]
                or observed["replay"] != receipt["id"]
                or observed["run"] != receipt["run"] or observed["assignment"] != receipt["assignment"]
                or observed["url"] not in receipt["result"]["response_urls"]
                or observed["session"] == observed["control_session"]
                or any(isinstance(v, str) and not v.strip() for v in observed.values())):
            raise ValueError("invalid or unrelated observation")
        receipt["witness"] = observed
    except (OSError, ValueError, TypeError, KeyError):
        receipt["witness_error"] = "Invalid or unrelated independent role and event observation."


def replay(data, host, name, *, cancelled=lambda: False, runner=scoped_process):
    from live_coverage import begin_guided
    path, content = helper_bytes(data["workspace"], name)
    begin_guided(data, host.state, name)
    argv = ["python3", str(path)] if path.suffix == ".py" else ["/bin/bash", str(path)] if path.suffix == ".sh" else [str(path)]
    rid = "RP-" + uuid4().hex[:16]
    witness = None
    if data.get("investigation_version") == 2 or data.get("mode") == "discover":
        witness = host.state / "runs" / data["run"] / "witness" / (rid + ".json")
        witness.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if witness.parent.is_symlink() or witness.exists() or witness.is_symlink():
            raise ValueError("unsafe or reused observation location")
    started = now()
    if cancelled():
        raise InterruptedError("replay cancelled")
    execution = dict(data, _replay_id=rid) if witness else data
    code, raw = runner(execution, host, argv, timeout=None, cancelled=cancelled)
    limitation = ""
    try:
        if raw.startswith(b"\x00record overflow"):
            raise ValueError("incomplete replay record: use sanitized evidence parts")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("expected replay object")
        observation = result.get("observation")
        if not isinstance(observation, str):
            raise ValueError("observation must be sanitized text")
        clean = sanitized(observation)
        if clean != observation and (isinstance(clean, str) or clean != json.loads(observation)):
            raise ValueError("unsafe replay observation")
        parts = []
        for value in evidence_parts(data, result):
            ref = f"replays/{rid}-{len(parts) + 1}.part"
            atomic_json(host.state / "runs" / data["run"] / ref, value)
            parts.append({"path": ref, "sha256": digest(value)})
        if set(result) != {"outcome", "response_urls", "observation"}:
            raise ValueError("helper must print only a JSON object with outcome, response_urls and observation")
        checked_publication(result, "live-engine.schema.json", "replay_result")
        result["response_urls"] = list(dict.fromkeys(public_url(url) for url in result["response_urls"]))
        if data.get("scope") and not all(url_allowed(data["scope"], url) for url in result["response_urls"]):
            raise ValueError("replay reported a response outside the declared scope")
        if cancelled():
            raise ValueError("replay interrupted by cancellation")
        if result["outcome"] != "unresolved" and (code != 0 or not result["response_urls"]):
            raise ValueError("a decisive replay requires exit 0 and an in-scope response")
        # Hash again after execution to reject a probe that replaced its own code.
        if helper_bytes(data["workspace"], name)[1] != content:
            raise ValueError("replay helper changed during execution")
    except (OSError, ValueError, UnicodeDecodeError, KeyError, TypeError, RecursionError) as exc:
        parts = []
        limitation = safe_text(str(exc), 500)
        result = {"outcome": "unresolved", "response_urls": [], "observation": "Replay was not accepted: " + limitation}
    receipt = {"schema_version": "2.0", "id": rid, "run": data["run"], "scope_sha256": scope_hash(data),
               "input_sha256": digest(data), "script": str(Path(name)), "script_sha256": hashlib.sha256(content).hexdigest(),
               "helper_artifact": "replays/" + rid + (path.suffix if re.fullmatch(r"\.[A-Za-z0-9]+", path.suffix) else ".txt"),
               "started_at": started, "finished_at": now(), "exit_code": code, "result": result, "limitation": limitation}
    if parts:
        receipt.update(parts=parts, parts_sha256=digest(parts))
    if data.get("investigation_version"):
        receipt["assignment"] = history(data, host.state)["assignments"][-1]["id"]
    elif data.get("mode") == "discover":
        receipt["assignment"] = data["run"]
    if witness:
        attach_witness(witness, receipt)
    checked_publication(receipt, "live-engine.schema.json", "replay")
    saved_helper = inside(host.state / "runs" / data["run"], host.state / "runs" / data["run"] / receipt["helper_artifact"])
    saved_helper.parent.mkdir(parents=True, exist_ok=True)
    saved_helper.write_bytes(content)
    saved_helper.chmod(0o600)
    atomic_json(host.state / "runs" / data["run"] / "replays" / (rid + ".json"), receipt)
    mirror_json(data, rid + ".json", receipt, replay=True)
    if data.get("investigation_version"):
        from live_proof import update_coverage
        update_coverage(data, host.state, receipt)
    return receipt
