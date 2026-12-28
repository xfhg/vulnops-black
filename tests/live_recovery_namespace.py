"""Opt-in Linux fault test. Run as root on an idle installed lab host.

Never use the host daemon, live network, credentials, lock or nftables table.
The parent creates fresh namespaces and the child refuses to run without them.
"""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def run(*args, check=True, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, timeout=60, **kwargs)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def namespaces():
    return [os.readlink("/proc/self/ns/" + name) for name in ("mnt", "pid", "net")]


def child(parent):
    require(os.getpid() == 1 and len(parent) == 3 and all(a != b for a, b in zip(parent, namespaces())),
            "missing disposable namespaces")
    require(len(json.loads(run("ip", "-j", "link").stdout)) == 1, "unexpected network")
    require(not run("nft", "list", "tables").stdout.strip(), "unexpected firewall")
    run("mount", "--make-rprivate", "/")
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    Path("/run/groups").mkdir()
    run("mount", "--bind", "/sys/fs/cgroup", "/run/groups")
    run("mount", "-o", "remount,bind,ro", "/run/groups")
    run("mount", "-t", "sysfs", "-o", "ro", "sysfs", "/sys")
    run("mount", "--bind", "/run/groups", "/sys/fs/cgroup")
    for directory in ("/var/lib/vulnops-live", "/etc/vulnops-live", "/var/lib/docker", "/var/lib/containerd"):
        if Path(directory).is_dir():
            run("mount", "-t", "tmpfs", "tmpfs", directory)
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/usr/sbin:/bin:/sbin", HOME="/run", DOCKER_CONFIG="/run/test-config",
                      DOCKER_HOST="unix:///run/test-docker.sock", PYTHONDONTWRITEBYTECODE="1")
    run("ip", "link", "set", "lo", "up")
    from live_host import STATE, Host, BRIDGE, NETWORK, ENV_FILE, nft_rules
    from live_contract import compile_scope
    from live_supervisor import ownership
    import live_cleanup
    require(all(os.path.ismount(p) for p in (STATE, ENV_FILE.parent, "/run")), "missing private state")
    STATE.chmod(0o700)
    ENV_FILE.touch(mode=0o600)
    config = Path("/run/daemon.json")
    config.write_text("{}")
    log = Path("/run/test-daemon.log")

    def start():
        with log.open("ab") as stream:
            process = subprocess.Popen(["dockerd", "--config-file", str(config), "--host", os.environ["DOCKER_HOST"],
                                        "--storage-driver=vfs", "--bridge=none", "--iptables=false", "--ip6tables=false",
                                        "--ip-forward=false", "--ip-masq=false", "--data-root=/run/docker-data",
                                        "--exec-root=/run/docker-exec", "--pidfile=/run/test-docker.pid"],
                                       stdout=stream, stderr=stream)
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(log.read_text()[-1200:])
            if not run("docker", "info", check=False).returncode:
                root = run("docker", "info", "--format", "{{.DockerRootDir}}").stdout.strip()
                require(root == b"/run/docker-data", "refusing unexpected daemon")
                return process
            time.sleep(0.1)
        raise RuntimeError("private daemon startup failed")

    # Install into this private mount namespace only. Execute the exact installed
    # command. The physical host's service manager and its unit files stay unchanged.
    units = Path("/etc/systemd/system")
    installed = Path("/opt/vulnops")
    require(installed.is_dir() and units.is_dir(), "expected installed lab layout")
    run("mount", "--bind", str(ROOT), str(installed))
    run("mount", "-o", "remount,bind,ro", str(installed))
    run("mount", "-t", "tmpfs", "tmpfs", str(units))
    require(os.path.ismount(units) and installed.samefile(ROOT), "missing private installation")
    names = ("vulnops-live-recover.service", "vulnops-live-recover.timer")
    for name in names:
        source = (ROOT / "deploy/live-engines" / name).read_bytes()
        (units / name).write_bytes(source)
        require((units / name).read_bytes() == source, "recovery unit differs")
    run("systemd-analyze", "verify", "--man=no", "--generators=no", *(str(units / name) for name in names))
    service = (units / names[0]).read_text()
    require("ExecCondition" not in service and "ConditionPathExists" not in service, "watchdog disabled offline")
    command = next(s for s in service.splitlines() if s.startswith("ExecStart=")).split("=", 1)[1]
    watchdog = command.split()
    require(Path(watchdog[1]).samefile(ROOT / "scripts/live-engines.py"), "wrong watchdog revision")
    print("Verified installed unit, timer and command in private mount namespace.", flush=True)
    daemon = start()
    try:
        # A foreign network with the correct name must never be repaired or used.
        run("docker", "network", "create", "--opt", "com.docker.network.bridge.name=wrong0", NETWORK)
        host = Host()
        try:
            host.verify_network()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("accepted wrong interface")
        run("docker", "network", "rm", NETWORK)
        host.provision_network()
        original = host.network_id
        run("docker", "network", "rm", NETWORK)
        replacement = Host()
        replacement.provision_network()
        require(original != replacement.network_id, "missing replacement")
        try:
            host.verify_network()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("accepted changed network ID")
        print("Rejected foreign bridge and replaced network ID.", flush=True)
        host = replacement
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            tar.addfile(tarfile.TarInfo("test-only"))
        run("docker", "import", "-", "fixture:local", input=archive.getvalue())
        other = run("docker", "create", "--network", "none", "--name", "unrelated", "fixture:local", "/dummy").stdout.strip()
        data = {"run": "test-run", "input": ""}
        name = "vulnops-live-probe-" + "7"*16
        with ownership(data):
            record = live_cleanup.begin(host, data, "probe", probe=name)
            container = run("docker", "create", "--network", host.network_id, "--name", name,
                            "--label", "com.vulnops.live.probe=true", "--label", "com.vulnops.live.run=test-run",
                            "--label", "com.vulnops.live.operation=" + record["id"], "fixture:local", "/dummy").stdout.decode().strip()
            live_cleanup.update(STATE, record, phase="created", container=container)
            scope = compile_scope({"application": "lab", "targets": [
                {"host": "192.0.2.10", "ports": [443], "protocol": "tcp"}]})
            try:
                host.firewall(scope)
            except RuntimeError:
                pass
            else:
                raise RuntimeError("egress opened without a running probe")
            # Seed a stale permission in this empty network namespace to test emergency denial.
            run("nft", "-f", "-", input=nft_rules(scope).encode())
            run(*watchdog)
            require(b"192.0.2.10" in run("nft", "list", "table", "inet", "vulnops_live").stdout, "active owner disrupted")
            daemon.terminate()
            daemon.wait(timeout=45)
            try:
                host.remove_probe(record)
            except RuntimeError:
                live_cleanup.update(STATE, record, phase="cleanup_failed")
            else:
                raise RuntimeError("daemon outage counted as absence")
        require(not (STATE / "current-run.json").exists(), "process lease remains")
        require(run(*watchdog, check=False).returncode != 0, "offline watchdog reported success")
        closed = run("nft", "list", "table", "inet", "vulnops_live").stdout
        require(b"192.0.2.10" not in closed and b"drop" in closed and BRIDGE.encode() in closed, "egress not closed")
        require(live_cleanup.pending(STATE) == record, "lost pending state")
        try:
            with ownership(data):
                raise AssertionError("pending cleanup admitted new work")
        except RuntimeError:
            pass
        print("Daemon offline. Egress closed, cleanup retained, new work barred.", flush=True)
        daemon = start()
        run(*watchdog)
        run(*watchdog)
        require(not live_cleanup.pending(STATE), "recovery incomplete")
        require(run("docker", "ps", "-aq", "--no-trunc").stdout.strip() == other, "wrong cleanup inventory")
        # A process killed before normal cleanup also leaves enough state for the timer.
        pid = os.fork()
        if pid == 0:
            with ownership(data):
                live_cleanup.begin(host, data, "probe", probe=name)
                os._exit(37)
        require(os.waitpid(pid, 0)[1] == 37 << 8, "fault injection failed")
        run(*watchdog)
        require(not live_cleanup.pending(STATE) and not (STATE / "current-run.json").exists(), "stale owner survived")
        print("Recovered handled failure and dead owner. Repeat idle. Unrelated container intact.", flush=True)
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=45)


if __name__ == "__main__":
    require(sys.platform == "linux" and os.geteuid() == 0 and os.environ.get("VULNOPS_LIVE_HOST_TEST") == "1",
            "requires opt-in administrative Linux test")
    if len(sys.argv) == 1:
        os.execvp("unshare", ["unshare", "--mount", "--net", "--pid", "--fork", "--mount-proc",
                              sys.executable, "-IB", str(Path(__file__).resolve()), *namespaces()])
    child(sys.argv[1:])
