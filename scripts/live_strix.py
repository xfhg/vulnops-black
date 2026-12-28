"""Run one pinned Strix CLI under the existing live supervisor."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
from urllib.parse import urljoin, urlsplit
from urllib.request import urlopen

from live_api import Client, normalized
from live_contract import atomic_json, checked_json, checked_publication, digest, public_url, safe_text
from live_strix_docker import LABEL, endpoint, sandbox_hosts

UID = 50491
ACTIVE = "strix-active.json"


def native_coverage(row):
    """Keep ledger diagnostics separate from the independent case inventory."""
    counts = dict(needs_follow_up=0, agent_recorded_no_coverage=0, unrecorded_risk_class=0, other=0)
    for gap in row.get("gaps", []):
        kind = gap.get("kind") if isinstance(gap, dict) else None
        counts[kind if isinstance(kind, str) and kind in counts else "other"] += 1
    counts["other"] += max(0, int(row["summary"]["gaps"]) - sum(counts.values()))
    return counts


def installed(state, pin):
    path = state / "strix.tar.gz"
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() == pin["sha256"]


def install(state, pin, *, offline=False, archive=None):
    if installed(state, pin):
        return
    if offline and not archive:
        raise RuntimeError("pinned Strix CLI archive missing or corrupt")
    with tempfile.TemporaryDirectory(dir=state) as folder, (Path(folder) / "download").open("w+b") as target:
        with (archive.open("rb") if archive else urlopen(pin["url"], timeout=120)) as source:
            shutil.copyfileobj(source, target)
        target.seek(0)
        if hashlib.file_digest(target, "sha256").hexdigest() != pin["sha256"]:
            raise RuntimeError("Strix download checksum mismatch")
        os.replace(target.name, state / "strix.tar.gz")


def extract(state, pin, binary):
    with tarfile.open(state / "strix.tar.gz", "r:gz") as archive:
        member = archive.getmember("strix-" + pin["version"].lstrip("v") + "-linux-x86_64")
        if not member.isfile():
            raise RuntimeError("invalid Strix release archive")
        with archive.extractfile(member) as src, binary.open("xb") as dest:
            shutil.copyfileobj(src, dest)
    binary.chmod(0o555)


def controller_args(work, targets):
    # The CLI sees only its report directory, single-run Docker endpoint and
    # a disposable home. Only the sandbox has permission to contact targets.
    args = ["setpriv", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
            "--reuid", str(UID), "--regid", str(UID), "--clear-groups", "--",
            "bwrap", "--die-with-parent", "--unshare-user", "--uid", "0", "--gid", "0", "--disable-userns",
            "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--cap-drop", "ALL",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home"]
    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/ca-certificates",
                 "/etc/pki", "/etc/nsswitch.conf", "/etc/ld.so.cache", "/etc/services", "/etc/protocols"):
        if Path(path).exists():
            args += ["--ro-bind", path, path]
    for name in ("strix", "instructions", "api.sock", "hosts"):
        args += ["--ro-bind", str(work / name), "/etc/hosts" if name == "hosts" else "/" + name]
    args += ["--bind", str(work / "data"), "/data", "--chdir", "/data", "--", "/strix", "-n",
             "--instruction-file", "/instructions"]
    for target in targets:
        args += ["--target", target]
    return args


def target_args(data):
    targets = []
    for row in data["endpoints"]:
        url = public_url(row["url"])
        parsed = urlsplit(url)
        # Native Strix accepts HTTP URLs or host names. Full non-HTTP ports and
        # protocols are preserved in the instructions and enforced by nftables.
        targets.append(url if parsed.scheme in {"http", "https"} else parsed.hostname)
    return list(dict.fromkeys(targets))


def read_native(work, active):
    files = list((work / "data").glob("strix_runs/*/run.json"))
    if len(files) != 1 or files[0].resolve() != files[0]:
        raise ValueError("expected one private Strix result")
    path = files[0]
    row = checked_json(path, limit=float("inf"))
    if (row["run_id"] != path.parent.name or row["run_name"] != row["run_id"]
            or not row["non_interactive"] or digest(row["user_instruction"]) != active["instruction"]
            or [t["original"] for t in row["targets_info"]] != active["targets"]):
        raise ValueError("Strix native run did not match the authorized input")
    return path.parent, row


class Strix:
    engine = "strix"
    request_budget = None

    def __init__(self, host):
        from live_host import command, NETWORK
        self.host, self.command, self.network = host, command, NETWORK
        self.pin = host.pins[self.engine]
        self.marker = host.state / ACTIVE
        self.process = self.proxy = None
        self.limitations = []
        self.permissions = []
        self.active = checked_json(self.marker) if self.marker.exists() else None
        if self.active:
            if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", self.active["run"]):
                raise ValueError("invalid Strix recovery identity")
            self.work = Path(self.active["work"])
            if (self.work.parent != Path("/var/tmp") or not self.work.name.startswith("vulnops-strix-")
                    or self.work.is_symlink() or (self.work.exists() and self.work.stat().st_uid != 0)):
                raise ValueError("invalid private Strix directory")

    def health(self):
        if not installed(self.host.state, self.pin):
            raise RuntimeError("Strix CLI integrity check failed")
        self.command(["docker", "image", "inspect", self.pin["image"]])
        return {"version": self.pin["version"]}

    def authenticate(self):
        # Recovery uses the root-owned local record only, without gateway access.
        return None

    def configure(self, gateway):
        if self.active:
            raise RuntimeError("recover the previous Strix run before starting a new one")
        try:
            pwd.getpwuid(UID)
        except KeyError:
            pass
        else:
            raise RuntimeError("Strix controller UID is already allocated")
        if self.command(["pgrep", "-u", str(UID)], check=False).returncode != 1:
            raise RuntimeError("Strix controller UID is busy")
        net = self.host.verify_network()
        if net.get("Containers"):
            raise RuntimeError("Strix needs the live bridge to itself")
        self.gateway = gateway
        # The controller can talk only to the selected model and the sandbox's
        # local intercept proxy. Pin the gateway, including external overrides.
        model = self.host.infrastructure()[0]
        hostname = urlsplit(gateway["LIVE_LLM_BASE_URL"]).hostname
        self.hosts = "127.0.0.1 localhost\n" + "".join(
            f"{ipaddress.ip_network(n).network_address} {hostname}\n" for n in model["networks"])
        self.permissions = [model, {"networks": [n["Subnet"] for n in net["IPAM"]["Config"] if n.get("Subnet")],
                                    "protocol": "tcp", "ports": [[48080, 48080]]}]

    def create(self, data, profile_id):
        run = data["run"]
        if self.active or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", run):
            raise ValueError("invalid or duplicate Strix run")
        prompt = Client.create_body(self, data, profile_id)["goal"].strip()
        targets = target_args(data)
        self.work = Path(tempfile.mkdtemp(prefix="vulnops-strix-", dir="/var/tmp"))
        self.active = {"run": run, "work": str(self.work), "targets": targets,
                       "instruction": digest(prompt), "model": self.gateway["LIVE_LLM_MODEL"]}
        atomic_json(self.marker, self.active)
        self.work.chmod(0o711)
        (self.work / "data").mkdir(mode=0o700)
        os.chown(self.work / "data", UID, UID)
        for name, value in (("instructions", prompt), ("hosts", self.hosts)):
            path = self.work / name
            path.write_text(value)
            path.chmod(0o400)
            os.chown(path, UID, UID)
        extract(self.host.state, self.pin, self.work / "strix")
        hosts = sandbox_hosts(data["scope"], data["endpoints"])
        self.host.verify_network()
        self.proxy = endpoint(self.work / "api.sock", UID, self.pin["image"], self.network, run, hosts, host=self.host)
        self.proxy.__enter__()
        env = dict(PATH="/usr/local/bin:/usr/bin:/bin", USER="vulnops-strix", HOME="/home", TMPDIR="/tmp", LANG="C.UTF-8",
                   DOCKER_HOST="unix:///api.sock", STRIX_IMAGE=self.pin["image"], STRIX_RUN_ID=run,
                   STRIX_DOCKER_SANDBOX_NETWORK=self.network, STRIX_TELEMETRY="0", STRIX_NO_UPDATE_CHECK="1",
                   OPENAI_AGENTS_DISABLE_TRACING="1", LITELLM_LOCAL_MODEL_COST_MAP="True",
                   STRIX_LLM="openai/" + self.active["model"], STRIX_API_TYPE="chat_completions",
                   LLM_API_KEY=self.gateway["LIVE_LLM_API_KEY"], LLM_API_BASE=self.gateway["LIVE_LLM_BASE_URL"])
        with (self.work / "native.log").open("xb") as log:
            os.fchmod(log.fileno(), 0o600)
            self.process = subprocess.Popen(controller_args(self.work, targets), env=env, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=log, start_new_session=True)
        return run

    def tasks(self):
        if not self.active:
            return []
        run = self.active["run"]
        # The scoped API proxy dies with the original supervisor. An orphan is
        # interrupted, never silently restarted or credited as a successful run.
        return [{"id": run, "name": "vulnops-" + run + "-strix", "status": "cancelled"}]

    def check_id(self, task_id):
        if not self.active or task_id != self.active["run"]:
            raise ValueError("Strix task does not belong to this run")

    def task(self, task_id):
        self.check_id(task_id)
        code = self.process.poll()
        if code is None:
            return {"status": "running"}
        if code not in (0, 2):
            raise RuntimeError(f"Strix CLI exited with code {code}")
        root, native = read_native(self.work, self.active)
        report = root / "penetration_test_report.md"
        count = len(self.findings(root))
        if (native["status"] != "completed" or not native.get("end_time") or code != (2 if count else 0)
                or report.is_symlink() or not report.is_file() or not report.stat().st_size):
            raise ValueError("incomplete or inconsistent Strix final report")
        coverage = root / "coverage.json"
        if coverage.exists():
            row = checked_json(coverage, limit=float("inf"))
            if row["run_id"] != native["run_id"] or row["summary"]["findings_filed"] != count:
                raise ValueError("Strix coverage differs from findings")
            self.native_coverage = native_coverage(row)
            self.native_diagnostics = []
            key = self.host.values.get("LIVE_LLM_API_KEY")
            for gap in row.get("gaps", []):
                if not isinstance(gap, dict):
                    continue
                entry = {"record_sha256": digest(gap)}
                for field in ("kind", "agent", "risk_class", "reason", "status"):
                    value = gap.get(field)
                    if isinstance(value, str) and value.strip():
                        entry[field] = safe_text(value.replace(key, "<redacted>") if key else value)
                self.native_diagnostics.append(entry)
            if not row["completeness"]["complete"]:
                self.limitations.append("Strix reported an incomplete native scan.")
                return {"status": "failed"}
        else:
            self.limitations.append("Strix did not publish native coverage metadata.")
        return {"status": "completed"}

    @staticmethod
    def findings(root):
        path = root / "vulnerabilities.json"
        rows = checked_json(path, limit=float("inf")) if path.exists() else []
        if not isinstance(rows, list):
            raise ValueError("invalid Strix findings index")
        ids = [r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate Strix finding identity")
        return rows

    def collect(self, task_id):
        self.check_id(task_id)
        root, _ = read_native(self.work, self.active)
        observations = []
        for index, native in enumerate(self.findings(root), 1):
            try:
                observations.append(self.observation(task_id, native))
            except (ValueError, KeyError, TypeError):
                # Parser and validation errors can include raw evidence.
                self.limitations.append(f"Strix finding record {index} could not be published.")
        return observations

    def observation(self, task_id, native):
        fid = native["id"]
        key = self.host.values.get("LIVE_LLM_API_KEY")

        def field(name):
            value = str(native.get(name) or "")
            # Inline shell examples can contain several cookies and quoted delimiters.
            if re.search(r"(?i)cookie\s*:", value):
                return "<redacted>"
            return value.replace(key, "<redacted>") if key else value

        address = urljoin(field("target"), field("endpoint"))
        row = {"name": field("title"), "summary": field("description"),
               "severity": field("severity"), "cvss": native.get("cvss"), "enr_target": address}
        detail = {"report": field("technical_analysis"), "reproduction": {"steps": [
            {"request": field("method"), "expected": field("impact"), "proves": field("poc_description")}]}}
        record = normalized("strix", task_id, fid, row, detail, [])
        record["source_record_sha256"] = digest(native)
        return checked_publication(record, "live-engine.schema.json", "observation")

    def usage(self, task_id):
        self.check_id(task_id)
        _, row = read_native(self.work, self.active)
        u = row["llm_usage"]
        details = u.get("input_tokens_details") or [{}]
        return {"calls": u["requests"], "input_tokens": u["input_tokens"], "output_tokens": u["output_tokens"],
                "total_tokens": u["total_tokens"], "cache_read_tokens": details[0].get("cached_tokens", 0)}

    def pause(self, task_id):
        self.check_id(task_id)
        if self.process and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
            except ProcessLookupError:
                self.process.wait()

    def close(self):
        if not self.active:
            return
        run = self.active["run"]
        self.pause(run)
        if self.proxy:
            self.proxy.__exit__(None, None, None)
            self.proxy = None
        # A recovered supervisor has no Popen handle. Keep the UID deny rule until
        # the controller and all its children have actually disappeared.
        if self.command(["pgrep", "-u", str(UID)], check=False).returncode != 1:
            raise RuntimeError("cannot confirm Strix controller shutdown")
        query = ["docker", "ps", "-aq", "--no-trunc", "--filter", "label=" + LABEL + "=" + run]
        ids = self.command(query).stdout.split()
        if ids:
            self.command(["docker", "rm", "-f", "-v", *ids], timeout=60)
        if self.command(query).stdout.strip():
            raise RuntimeError("Strix sandbox remains")
        if self.work.exists():
            self.work.chmod(0o700)
            output = self.host.state / "runs" / run / "strix" / "native"
            output.mkdir(parents=True, exist_ok=True, mode=0o700)
            for name in ("data", "native.log"):
                if (self.work / name).exists():
                    shutil.move(self.work / name, output / name)
            shutil.rmtree(self.work)
        self.marker.unlink()
        self.active = None
