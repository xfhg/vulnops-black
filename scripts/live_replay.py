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

from advantage_contract import inside
from live_contract import DEFAULT_ARTIFACT_LIMIT, atomic_json, checked_publication, digest, mirror_json, public_url, safe_text, url_allowed
from live_host import NETWORK, command
from live_supervisor import now

OUTPUT_LIMIT = 128 * 1024


def bounded_process(argv, *, env, timeout, cancelled=lambda: False, pass_fds=()):
    """Drain output without writing raw proof data to disk or allowing an OOM."""
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True, pass_fds=pass_fds)
    output = bytearray()
    end = time.monotonic() + timeout
    expired = False
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        while selector.get_map():
            if (cancelled() or time.monotonic() >= end) and process.poll() is None:
                expired = True
                os.killpg(process.pid, signal.SIGKILL)
            for key, _ in selector.select(0.1):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                elif len(output) < OUTPUT_LIMIT:
                    output.extend(chunk[:OUTPUT_LIMIT - len(output)])
        process.wait()
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    return (124 if expired else process.returncode), bytes(output)


def scoped_process(data, host, argv, *, cwd=None, timeout=120, cancelled=lambda: False):
    workspace = Path(data["workspace"])
    cwd = inside(workspace, cwd or workspace)
    owner = workspace.stat()
    if owner.st_uid == 0:
        raise ValueError("prepare live probes as the unprivileged workstation operator")
    timeout = min(max(float(timeout or 1800), 0.1), 1800)
    host.disk_check(data["live_config"]["min_free_disk_gib"])
    host.firewall()
    name = "vulnops-live-probe-" + uuid4().hex[:16]
    attempted = False
    try:
        attempted = True
        command(["docker", "create", "--pull=never", "--name", name, "--network", NETWORK, "--label", "com.vulnops.live.probe=true",
                 "--label", "com.vulnops.live.run=" + data["run"], "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges:true", "--pids-limit", "16", "--memory", "64m", "--cpus", "0.25",
                 "--entrypoint", "/usr/bin/sleep", host.pins["artex-worker"]["image"], "infinity"])
        command(["docker", "start", name])
        info = json.loads(command(["docker", "inspect", name]).stdout)[0]
        pid = int(info["State"]["Pid"])
        if pid <= 0:
            raise RuntimeError("live probe network namespace did not start")
        host.firewall(data["scope"], dns=True)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
               "VULNOPS_LIVE_INPUT": data["input"]}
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
            return bounded_process(args, env=env, timeout=timeout, cancelled=cancelled, pass_fds=(resolver.fileno(),))
    finally:
        errors = []
        try:
            host.firewall()
        except Exception as exc:
            errors.append(safe_text(str(exc), 300))
        if attempted:
            try:
                inspect = command(["docker", "inspect", name], check=False)
                if inspect.returncode == 0:
                    labels = json.loads(inspect.stdout)[0].get("Config", {}).get("Labels", {})
                    if labels.get("com.vulnops.live.probe") != "true" or labels.get("com.vulnops.live.run") != data["run"]:
                        raise RuntimeError("replay container name has a different owner")
                    command(["docker", "rm", "-f", name], timeout=60)
                    if command(["docker", "inspect", name], check=False).returncode == 0:
                        errors.append("live replay container remains")
            except Exception as exc:
                errors.append(safe_text(str(exc), 300))
        if errors:
            raise RuntimeError("live replay cleanup failed: " + "; ".join(errors))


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


def replay(data, host, name, *, cancelled=lambda: False, runner=scoped_process, builtin=None):
    from live_coverage import begin_guided
    if builtin is not None:
        # Execute exactly the archived program. Do not import from the writable workspace.
        path, content = Path(name), builtin
        argv = ["python3", "-I", "-B", "-c", content.decode()]
    else:
        if Path(name).parts[:2] == ("helpers", "browser"):
            raise ValueError("the browser pass owns this helper path")
        path, content = helper_bytes(data["workspace"], name)
        begin_guided(data, host.state, name)
        argv = ["python3", str(path)] if path.suffix == ".py" else ["/bin/bash", str(path)] if path.suffix == ".sh" else [str(path)]
    rid = "RP-" + uuid4().hex[:16]
    started = now()
    code, raw = runner(data, host, argv, timeout=300, cancelled=cancelled)
    limitation = ""
    try:
        result = json.loads(raw)
        if not isinstance(result, dict) or set(result) != {"outcome", "response_urls", "observation"}:
            raise ValueError("helper must print only a JSON object with outcome, response_urls and observation")
        checked_publication(result, "live-engine.schema.json", "replay_result")
        result["response_urls"] = list(dict.fromkeys(public_url(url) for url in result["response_urls"]))
        if not all(url_allowed(data["scope"], url) for url in result["response_urls"]):
            raise ValueError("replay reported a response outside the declared scope")
        if result["outcome"] != "unresolved" and (code != 0 or not result["response_urls"]):
            raise ValueError("a decisive replay requires exit 0 and an in-scope response")
        # Hash again after execution to reject a probe that replaced its own code.
        if builtin is None and helper_bytes(data["workspace"], name)[1] != content:
            raise ValueError("replay helper changed during execution")
    except (ValueError, UnicodeDecodeError, KeyError, TypeError) as exc:
        limitation = safe_text(str(exc), 500)
        result = {"outcome": "unresolved", "response_urls": [], "observation": "Replay was not accepted: " + limitation}
    receipt = {"schema_version": "2.0", "id": rid, "run": data["run"], "scope_sha256": data["scope"]["sha256"],
               "input_sha256": digest(data), "script": str(Path(name)), "script_sha256": hashlib.sha256(content).hexdigest(),
               "helper_artifact": "replays/" + rid + (path.suffix if re.fullmatch(r"\.[A-Za-z0-9]+", path.suffix) else ".txt"),
               "started_at": started, "finished_at": now(), "exit_code": code, "result": result, "limitation": limitation}
    checked_publication(receipt, "live-engine.schema.json", "replay")
    saved_helper = inside(host.state / "runs" / data["run"], host.state / "runs" / data["run"] / receipt["helper_artifact"])
    saved_helper.parent.mkdir(parents=True, exist_ok=True)
    saved_helper.write_bytes(content)
    saved_helper.chmod(0o600)
    atomic_json(host.state / "runs" / data["run"] / "replays" / (rid + ".json"), receipt)
    mirror_json(data, rid + ".json", receipt, replay=True)
    return receipt
