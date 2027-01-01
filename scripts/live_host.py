"""Own the BlackArch live-engine containers and their scoped network egress."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
from urllib.parse import urlsplit
from urllib.request import urlopen

from live_gateway import audit_gateway
from live_api import Artex, AntiFox, APIError, check_gateway
import live_strix
import live_cleanup
from live_contract import ROOT, NEVER, digest, locks, resolve, safe_text, validate_compiled

STATE = Path("/var/lib/vulnops-live")
ENV_FILE = Path("/etc/vulnops-live/engines.env")
NETWORK = "vulnops-live-egress"
BRIDGE = "vnlive0"
PROJECT = "vulnops-live"
PREFIX = "vulnops-artex-task-"
# ARTEX 0.7.1 sandbox/validate.go and sandbox/docker.go. The runner uses
# daemon-wide names even when the network has a per-operation prefix.
RUNNER_TASK_ID = r"(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
RUNNER_NAME = re.compile(r"artex-(?:worker|egress)-" + RUNNER_TASK_ID)
GATEWAY_KEYS = ("LIVE_LLM_BASE_URL", "LIVE_LLM_MODEL", "LIVE_LLM_API_KEY")
SECRET_KEYS = ("ARTEX_ADMIN_PASSWORD", "ANTIFOX_ADMIN_PASSWORD", "ARTEX_PG_PASSWORD", "ANTIFOX_PG_PASSWORD", "ARTEX_RUNNER_TOKEN")


def command(argv, *, env=None, data=None, check=True, timeout=120):
    result = subprocess.run(argv, input=data, capture_output=True, text=True, env=env, timeout=timeout)
    if check and result.returncode:
        # Commands can handle API credentials. Never include their argv or environment.
        raise RuntimeError(f"{Path(argv[0]).name} failed ({result.returncode}): " + safe_text(result.stderr[-700:], 700))
    return result


def private_json(path, value):
    """Private deployment configuration is not a published finding artifact."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name("." + path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def read_env(path=ENV_FILE):
    path = Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077 or (os.geteuid() == 0 and path.stat().st_uid != 0):
        raise ValueError(f"{path} must be a private regular file (mode 0600)")
    values = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError("invalid live-engine environment file")
        value = value.strip()
        values[key] = json.loads(value) if value.startswith('"') else value
        if not isinstance(values[key], str) or "\n" in values[key] or "\x00" in values[key]:
            raise ValueError("invalid live-engine environment value")
    return values


def initialize_env(path=ENV_FILE):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink():
        raise ValueError("live-engine configuration directory may not be a symlink")
    path.parent.chmod(0o700)
    existing = read_env(path) if path.exists() else {}
    changed = False
    for key in SECRET_KEYS:
        if not existing.get(key):
            existing[key] = secrets.token_urlsafe(36)
            changed = True
    for key in GATEWAY_KEYS:
        if key not in existing:
            existing[key] = ""
            changed = True
    if changed:
        temp = path.with_suffix(".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write("# Internal service credentials. Leave LIVE_LLM_* empty to use audit sign-in.\n")
            for key, value in existing.items():
                stream.write(key + "=" + json.dumps(value) + "\n")
        os.chmod(temp, 0o600)
        temp.replace(path)
    return existing


def gateway(values, *, required=True):
    missing = [key for key in GATEWAY_KEYS if not values.get(key, "").strip()]
    if missing:
        if required:
            raise ValueError("configure " + ", ".join(missing) + " in " + str(ENV_FILE))
        return None
    parsed = urlsplit(values["LIVE_LLM_BASE_URL"])
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("LIVE_LLM_BASE_URL must be an HTTP(S) API base without credentials, query, or fragment")
    if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("LIVE_LLM_BASE_URL must be reachable from the containers; use the gateway's host address")
    return {key: values[key] for key in GATEWAY_KEYS}


WORKER_DIR = ROOT / "deploy/live-engines/artex-worker"


ARTEX_RECIPES = {
    "worker": ("Dockerfile", "requirements.txt", "chromium", "sitecustomize.py"),
    "proxy": ("proxy.Dockerfile", "recorder.py"),
    "controller": ("controller.Dockerfile", "recorder.patch"),
}


def artex_args(pins, component):
    if component == "controller":
        pin = pins["artex"]
        return {"ARTEX": pin["image"], "REVISION": pin["revision"], "VERSION": pin["version"],
                "SOURCE_SHA256": pin["source_sha256"]}
    base = {"EGRESS": pins["artex-egress-proxy"]["image"]} if component == "proxy" else {"ARTEX": pins["artex"]["image"]}
    return {**base, "WORKER": pins["artex-worker"]["image"]}


def artex_image(pins, component):
    inputs = [artex_args(pins, component)]
    for path in ARTEX_RECIPES[component]:
        inputs.append(hashlib.sha256((WORKER_DIR / path).read_bytes()).hexdigest())
    return f"vulnops-artex-{component}:" + digest(inputs)


def prepare_artex(pins, component, *, offline):
    image = artex_image(pins, component)
    inspect = ["docker", "image", "inspect", image]
    cached = command(inspect, check=False)
    if cached.returncode:
        if offline:
            raise RuntimeError(f"missing prepared ARTEX {component}; run live-engines.py install on the build host")
        recipe = ARTEX_RECIPES[component][0]
        build = ["docker", "build", "--pull=false", "--tag", image, "-f", str(WORKER_DIR / recipe)]
        for key, value in artex_args(pins, component).items():
            build.extend(["--build-arg", f"{key}={value}"])
        command([*build, str(WORKER_DIR)], timeout=1800)
        cached = command(inspect)
    row = json.loads(cached.stdout)[0]
    user = "" if component == "controller" else "10001:10001"
    if (row["Os"], row["Architecture"], row["Config"].get("User", "")) != ("linux", "amd64", user):
        raise RuntimeError(f"unexpected ARTEX {component} platform or user")
    return row


def compose_document(state=STATE, pins=None):
    pins = pins or locks()
    state = str(Path(state))
    logging = {"driver": "local", "options": {"max-size": "20m", "max-file": "3"}}
    def base(image, profile):
        # Compose can reuse a stopped dependency without DNS aliases when it
        # replaces only the network. Bind its service hash to this migration.
        return {"image": pins[image]["image"], "platform": "linux/amd64", "profiles": [profile], "restart": "no", "pull_policy": "never",
                "labels": {"com.vulnops.live.internal": "isolated"},
                "logging": logging, "security_opt": ["no-new-privileges:true"]}
    def database(engine):
        result = base("postgres", engine)
        result.update(environment={"POSTGRES_USER": engine, "POSTGRES_DB": engine, "POSTGRES_PASSWORD": "${" + engine.upper() + "_PG_PASSWORD}"},
                      volumes=[state + "/" + engine + "/postgres:/var/lib/postgresql/data"], networks=[engine + "-private"],
                      healthcheck={"test": ["CMD-SHELL", "pg_isready -U " + engine + " -d " + engine], "interval": "5s", "timeout": "3s", "retries": 20})
        return result
    common = {"OPENAI_API_KEY": "${LIVE_LLM_API_KEY:-}", "ANTHROPIC_API_KEY": ""}
    services = {"artex-db": database("artex"), "antifox-db": database("antifox")}
    runner = base("artex-runner", "artex")
    runner.update(networks=["artex-private"], volumes=["/var/run/docker.sock:/var/run/docker.sock",
        state + "/artex/data/tasks:/app/data/tasks", state + "/artex/data/egress-audit:/app/data/egress-audit"], environment={
        "ARTEX_RUNNER_TOKEN": "${ARTEX_RUNNER_TOKEN}", "ARTEX_WORKER_IMAGE": "${ARTEX_WORKER_IMAGE:-" + artex_image(pins, "worker") + "}",
        "ARTEX_EGRESS_PROXY_IMAGE": "${ARTEX_EGRESS_PROXY_IMAGE:-" + artex_image(pins, "proxy") + "}", "ARTEX_WORKSPACE_ROOT": "/app/data/tasks",
        "ARTEX_HOST_WORKSPACE_ROOT": state + "/artex/data/tasks", "ARTEX_AUDIT_ROOT": "/app/data/egress-audit",
        "ARTEX_HOST_AUDIT_ROOT": state + "/artex/data/egress-audit", "ARTEX_TASK_NET_PREFIX": PREFIX, "ARTEX_EGRESS_NET": NETWORK},
        healthcheck={"test": ["CMD-SHELL", "curl -fsS -H \"Authorization: Bearer $$ARTEX_RUNNER_TOKEN\" http://127.0.0.1:8789/v1/health"], "interval": "5s", "timeout": "3s", "retries": 20})
    services["artex-runner"] = runner
    app = base("artex", "artex")
    app["image"] = "${ARTEX_CONTROLLER_IMAGE:-" + artex_image(pins, "controller") + "}"
    app["command"] = ["-addr", ":8787", "-proxy", "127.0.0.1:8788"]
    app.update(networks={"artex-private": {}, "egress": {"gw_priority": 1}}, extra_hosts=["host.docker.internal:host-gateway"], ports=["127.0.0.1:8787:8787"],
        depends_on={"artex-db": {"condition": "service_healthy"}, "artex-runner": {"condition": "service_healthy"}},
        volumes=[state + "/artex/data:/app/data", state + "/artex/keys:/app/keys"], environment={**common,
        "ARTEX_PG_HOST": "artex-db", "ARTEX_PG_PORT": "5432", "ARTEX_PG_USER": "artex", "ARTEX_PG_PASSWORD": "${ARTEX_PG_PASSWORD}",
        "ARTEX_PG_DBNAME": "artex", "ARTEX_PG_SSLMODE": "disable", "ARTEX_LLM_PROVIDER": "openai",
        "ARTEX_LLM_MODEL": "${LIVE_LLM_MODEL:-}", "ARTEX_LLM_BASE_URL": "${LIVE_LLM_BASE_URL:-}",
        "ARTEX_LLM_PRIVATE_ENDPOINTS": "${LIVE_LLM_PRIVATE_ENDPOINTS:-}", "ARTEX_JWT_KEY_DIR": "/app/keys", "ARTEX_UPDATE_CHECK": "0",
        "ARTEX_SANDBOX": "required", "ARTEX_RUNNER_URL": "http://artex-runner:8789",
        "ARTEX_RUNNER_TOKEN": "${ARTEX_RUNNER_TOKEN}"},
        healthcheck={"test": ["CMD", "curl", "-fsS", "http://127.0.0.1:8787/api/health"], "interval": "5s", "timeout": "3s", "retries": 30})
    services["artex"] = app
    app = base("antifox", "antifox")
    app.update(networks={"antifox-private": {}, "egress": {"gw_priority": 1}}, extra_hosts=["host.docker.internal:host-gateway"], ports=["127.0.0.1:8797:8787"],
        depends_on={"antifox-db": {"condition": "service_healthy"}}, volumes=[state + "/antifox/data:/app/data"], environment={**common,
        # Seeded MCP tools use npx. Never wait for a registry outside the target scope.
        "NPM_CONFIG_OFFLINE": "true", "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "ANTIFOX_PG_DSN": "postgres://antifox:${ANTIFOX_PG_PASSWORD}@antifox-db:5432/antifox?sslmode=disable",
        "ANTIFOX_LLM_PROVIDER": "openai", "ANTIFOX_LLM_MODEL": "${LIVE_LLM_MODEL:-}", "ANTIFOX_LLM_BASE_URL": "${LIVE_LLM_BASE_URL:-}"},
        healthcheck={"test": ["CMD", "curl", "-fsS", "http://127.0.0.1:8787/api/health"], "interval": "5s", "timeout": "3s", "retries": 30})
    services["antifox"] = app
    doc = {"name": PROJECT, "services": services, "networks": {"artex-private": {"internal": True}, "antifox-private": {"internal": True}, "egress": {"external": True, "name": NETWORK}}}
    for network in doc["networks"].values():
        if network.get("internal"):
            network["driver_opts"] = {"com.docker.network.bridge.gateway_mode_" + family: "isolated"
                                      for family in ("ipv4", "ipv6")}
    return doc


def nft_rules(scope=None, infrastructure=(), protected=(), *, controller=None):
    if scope is not None:
        validate_compiled(scope)
    def rules(rows, verdict):
        lines = []
        for row in rows:
            ports = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in row["ports"])
            for version, family in ((4, "ip"), (6, "ip6")):
                nets = [str(n) for n in map(ipaddress.ip_network, row["networks"]) if n.version == version]
                if nets:
                    lines.append(f"    {family} daddr {{ {', '.join(nets)} }} {row['protocol']} dport {{ {ports} }} counter {verdict}")
        return lines
    deny = [{"networks": [str(net)], "protocol": p, "ports": [[1, 65535]]} for net in NEVER for p in ("tcp", "udp")]
    reserved = [{"networks": [str(net)], "protocol": p, "ports": [[1, 65535]]} for net in protected for p in ("tcp", "udp")]
    blocked = rules(deny, "drop") + rules(scope["exclusions"] if scope else [], "drop")
    outgoing = blocked + rules(infrastructure, "accept") + rules(reserved, "drop")
    outgoing += rules(scope["targets"] if scope else [], "accept") + ["    counter drop"]
    # Idempotent add, delete and recreation are one atomic nft transaction.
    # No preliminary inspection can mistake an error for an empty table.
    lines = ["add table inet vulnops_live", "delete table inet vulnops_live", "table inet vulnops_live {",
        "  chain forward {", "    type filter hook forward priority -10; policy accept;",
        f'    iifname != "{BRIDGE}" return', *outgoing, "  }", "  chain input {",
        "    type filter hook input priority -10; policy accept;", f'    iifname != "{BRIDGE}" return',
        "    ct direction reply ct state established,related accept", *outgoing, "  }"]
    if controller is not None:
        # Positive UID matches only. Orphan TCP retransmissions can lack skuid.
        prefix = f"    meta skuid {live_strix.UID} "
        lines.extend(["  chain output {", "    type filter hook output priority -30; policy accept;",
                      *(prefix + rule.strip() for rule in rules(controller, "accept")),
                      prefix + "counter reject", "  }"])
    lines.append("}")
    return "\n".join(lines) + "\n"


def close_firewall():
    """Works before Docker starts, including on host boot."""
    rules = nft_rules(controller=[] if (STATE / live_strix.ACTIVE).exists() else None)
    command(["nft", "--check", "-f", "-"], data=rules)
    command(["nft", "-f", "-"], data=rules)


def verify_idle_tasks(tasks):
    """The same strict inventory check applies before and after the service restart."""
    terminal = {"done", "completed", "failed", "timeout", "cancelled", "archived", "paused"}
    for task in tasks:
        if (not isinstance(task, dict) or type(task.get("paused", False)) is not bool
                or not re.fullmatch(r"[1-9][0-9]*", str(task.get("id", "")))
                or not isinstance(task.get("name"), str) or not task["name"].strip()
                or task.get("status") not in terminal):
            raise RuntimeError("unreconciled active or malformed task before launch")


class Host:
    def __init__(self, state=STATE, env_file=ENV_FILE):
        self.state, self.env_file = Path(state), Path(env_file)
        self.pins = locks()
        self.values = read_env(env_file)
        self.compose_path = self.state / "compose.json"
        self.strix = None
        self.network_id = None
        self.active_engine = None

    def environment(self):
        values = {**os.environ, **self.values}
        if self.values.get("LIVE_LLM_BASE_URL"):
            p = urlsplit(self.values["LIVE_LLM_BASE_URL"])
            values["LIVE_LLM_PRIVATE_ENDPOINTS"] = f"{p.hostname}:{p.port or (443 if p.scheme == 'https' else 80)}"
        return values

    @contextmanager
    def model_access(self, *, artex=False):
        # A partial explicit override must never silently use the operator's quota.
        if any(self.values.get(key, "").strip() for key in GATEWAY_KEYS):
            settings = gateway(self.values)
            self.verify_network()
            yield settings
            return
        network = self.verify_network()
        address = next((row["Gateway"] for row in network["IPAM"]["Config"] if row.get("Gateway")
                        and ipaddress.ip_address(row["Gateway"]).version == 4), None)
        if not address:
            raise RuntimeError("live bridge has no IPv4 gateway")
        previous = self.values
        with audit_gateway(ROOT, address, artex=artex) as local:
            self.values = {**previous, **local}
            try:
                yield local
            finally:
                self.values = previous

    def check_gateway(self):
        g = gateway(self.values)
        result = {"checked_at": datetime.now(timezone.utc).isoformat(), **check_gateway(g)}
        private_json(self.state / "gateway-check.json", {**result, "configuration_sha256": digest(g)})
        return result

    def compose(self, *args, check=True, timeout=180, data=None):
        return command(["docker", "compose", "--env-file", "/dev/null", "-p", PROJECT, "-f", str(self.compose_path), *args], env=self.environment(), check=check, timeout=timeout, data=data)

    def configure_files(self):
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.state.is_symlink():
            raise ValueError("live-engine state directory may not be a symlink")
        self.state.chmod(0o700)
        # The pinned ARTEX file tools use os.OpenRoot as artex-exec (GID
        # 10001). They must open the data mount and each task parent, but
        # only the native run leaf should be writable by that group.
        data = self.state / "artex/data"
        if data.parent.is_symlink() or data.is_symlink():
            raise ValueError("ARTEX data directory may not be a symlink")
        for directory in ("runs", "artex/data/tasks", "artex/data/egress-audit", "artex/keys", "artex/postgres", "antifox/data", "antifox/postgres"):
            (self.state / directory).mkdir(parents=True, exist_ok=True, mode=0o700)
        for private in (data / "transcripts", data / "traffic"):
            if private.is_symlink():
                raise ValueError("ARTEX private directory may not be a symlink")
            private.mkdir(exist_ok=True, mode=0o700)
            private.chmod(0o700)
        os.chown(data, 0, 10001)
        data.chmod(0o750)
        document = compose_document(self.state, self.pins)
        guard = live_cleanup.pending(self.state)
        if guard:
            for service in document["services"].values():
                service["labels"]["com.vulnops.live.operation"] = guard["id"]
            document["services"]["artex-runner"]["environment"]["ARTEX_TASK_NET_PREFIX"] = self.worker_prefix()
        private_json(self.compose_path, document)

    def provision_network(self):
        names = command(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.splitlines()
        if NETWORK not in names:
            command(["docker", "network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.name=" + BRIDGE,
                     "--opt", "com.docker.network.bridge.enable_icc=false", "--label", "com.vulnops.live=true", NETWORK])
        self.verify_network()

    def verify_network(self):
        rows = json.loads(command(["docker", "network", "inspect", NETWORK]).stdout)
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise RuntimeError("invalid live network inspection")
        row = rows[0]
        options = row.get("Options") or {}
        if (row.get("Name") != NETWORK or row.get("Driver") != "bridge"
                or not isinstance(row.get("Id"), str) or not re.fullmatch("[0-9a-f]{64}", row["Id"])
                or self.network_id not in (None, row["Id"])
                or not isinstance(row.get("Labels"), dict) or row["Labels"].get("com.vulnops.live") != "true"
                or not isinstance(options, dict) or not isinstance(row.get("Containers"), dict)
                or options.get("com.docker.network.bridge.name") != BRIDGE
                or options.get("com.docker.network.bridge.enable_icc") != "false"
                or not (Path("/sys/class/net") / BRIDGE / "bridge").is_dir()):
            raise RuntimeError("untrusted or replaced live network bridge")
        self.network_id = row["Id"]
        return row

    def verify_attachment(self, info, *, engine=None, allow_workers=False):
        attached = info["NetworkSettings"]["Networks"]
        expected = {NETWORK}
        if engine:
            private = PROJECT + "_" + engine + "-private"
            expected.add(private)
            internal, = json.loads(command(["docker", "network", "inspect", private]).stdout)
            members = {info["Id"]}
            for name in self.dependencies(engine):
                ids = self.service_ids(name)
                if len(ids) != 1 or ids[0] in members:
                    raise RuntimeError("unexpected private engine dependency")
                members.add(ids[0])
            if (internal.get("Name") != private or internal.get("Internal") is not True or internal.get("Driver") != "bridge"
                    or not isinstance(internal.get("Containers"), dict) or set(internal["Containers"]) != members
                    or any((internal.get("Options") or {}).get("com.docker.network.bridge.gateway_mode_" + family)
                           != "isolated" for family in ("ipv4", "ipv6"))
                    or any(entry.get("Gateway") for entry in (internal.get("IPAM") or {}).get("Config", []))
                    or not internal.get("Id") or attached.get(private, {}).get("NetworkID") != internal["Id"]
                    or (internal.get("Labels") or {}).get("com.docker.compose.project") != PROJECT):
                raise RuntimeError("unexpected private engine network")
        network = self.verify_network()
        if (set(attached) != expected or attached[NETWORK].get("NetworkID") != self.network_id
                or not info["State"]["Running"] or info["Id"] not in network["Containers"]
                or not allow_workers and set(network["Containers"]) != {info["Id"]}):
            raise RuntimeError("unexpected live network attachment")
        extra = set(network["Containers"]) - {info["Id"]}
        if extra and (engine != "artex" or not allow_workers
                      or not extra <= set(self.worker_inventory(bridge_only=True)[0])):
            raise RuntimeError("unknown container on the live bridge")

    def service_ids(self, name):
        query = ["docker", "ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project=" + PROJECT,
                 "--filter", "label=com.docker.compose.service=" + name]
        ids = command(query).stdout.split()
        labels = ["--filter", "label=com.vulnops.live.internal=isolated"]
        guard = live_cleanup.pending(self.state)
        if guard:
            labels.extend(["--filter", "label=com.vulnops.live.operation=" + guard["id"]])
            if ids and guard.get("services") and ids != [guard["services"].get(name)]:
                raise RuntimeError("live service identity changed")
        if ids and set(command([*query, *labels]).stdout.split()) != set(ids):
            raise RuntimeError("foreign live-engine service")
        return ids

    def verify_service(self, engine):
        ids = self.service_ids(engine)
        if len(ids) != 1:
            raise RuntimeError("expected one running live-engine service")
        info, = json.loads(command(["docker", "container", "inspect", ids[0]]).stdout)
        if info["Id"] != ids[0]:
            raise RuntimeError("live service identity changed")
        self.verify_attachment(info, engine=engine, allow_workers=engine == "artex")
        return ids[0]

    def verify_sandbox(self, identity, run):
        info, = json.loads(command(["docker", "container", "inspect", identity]).stdout)
        if info["Id"] != identity or info["Config"]["Labels"].get("com.vulnops.live.strix") != run:
            raise RuntimeError("foreign Strix sandbox")
        self.verify_attachment(info)

    def protected_networks(self):
        out = []
        names = command(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.splitlines()
        for name in (NETWORK, PROJECT + "_artex-private", PROJECT + "_antifox-private"):
            if name == NETWORK or name in names:
                info, = json.loads(command(["docker", "network", "inspect", name]).stdout)
                out += [ipaddress.ip_network(row["Subnet"], strict=False) for row in info["IPAM"]["Config"] if row.get("Subnet")]
        return out

    def verify_opening(self):
        if self.active_engine in ("artex", "antifox"):
            self.verify_service(self.active_engine)
            return
        network = self.verify_network()
        if self.active_engine == "strix":
            # The proxy creates the sandbox only after the controller starts.
            if network["Containers"]:
                raise RuntimeError("live bridge already in use before Strix launch")
        else:
            guard = live_cleanup.pending(self.state)
            if not guard or guard["operation"] != "probe" or set(network["Containers"]) != {guard.get("container")}:
                raise RuntimeError("expected one owned probe on the live bridge")
            info, = json.loads(command(["docker", "container", "inspect", guard["container"]]).stdout)
            self.verify_attachment(info)

    def infrastructure(self, *, gateway_access=True):
        out = []
        g = gateway(self.values, required=False) if gateway_access else None
        if g:
            p = urlsplit(g["LIVE_LLM_BASE_URL"])
            if p.hostname == "host.docker.internal":
                info = json.loads(command(["docker", "network", "inspect", "bridge"]).stdout)[0]
                addresses = [row["Gateway"] for row in info["IPAM"]["Config"] if row.get("Gateway")]
            else:
                addresses = resolve(p.hostname)
            out.append({"networks": [str(ipaddress.ip_network(x, strict=False)) for x in addresses], "protocol": "tcp", "ports": [[p.port or (443 if p.scheme == "https" else 80)] * 2]})
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            words = line.split()
            if len(words) >= 2 and words[0] == "nameserver":
                try:
                    addr = ipaddress.ip_address(words[1])
                except ValueError:
                    continue
                if not addr.is_loopback:
                    out.extend({"networks": [str(ipaddress.ip_network(str(addr)))], "protocol": p, "ports": [[53, 53]]} for p in ("tcp", "udp"))
        return out

    def firewall(self, scope=None, *, provider=False, dns=False):
        opening = scope is not None or provider or dns
        if opening:
            self.verify_opening()
        controller = None
        if (self.strix and self.strix.permissions) or (self.state / live_strix.ACTIVE).exists():
            controller = self.strix.permissions if self.strix and provider else []
        # While Strix runs, no gateway or DNS egress from the sandbox.
        infra = self.infrastructure(gateway_access=provider) if controller is None and (provider or dns) else ()
        text = nft_rules(scope, infra, self.protected_networks() if opening else (), controller=controller)
        command(["nft", "--check", "-f", "-"], data=text)
        if opening:
            self.verify_opening()
        command(["nft", "-f", "-"], data=text)

    def client(self, engine):
        if engine == "strix":
            return live_strix.Strix(self)
        def setup():
            text = self.compose("logs", "--no-color", "--tail", "500", "artex").stdout
            tokens = re.findall(r"Setup token for the /setup page:\s*([0-9a-f]{32})", text)
            if not tokens:
                raise APIError("ARTEX did not expose a bootstrap token in its private container log")
            return tokens[-1]
        cls, port = (Artex, 8787) if engine == "artex" else (AntiFox, 8797)
        return cls(f"http://127.0.0.1:{port}", self.values[engine.upper() + "_ADMIN_PASSWORD"], setup_token=setup)

    def is_running(self, engine):
        if engine == "strix":
            return (self.state / live_strix.ACTIVE).exists()
        return bool(self.service_ids(engine))

    def remove_probe(self, record):
        name = record["probe"]
        # A failed inspection is ambiguous. Only a successful exact inventory can prove absence.
        if not re.fullmatch("vulnops-live-probe-[a-f0-9]{16}", name):
            raise RuntimeError("invalid live probe name")
        query = ["docker", "ps", "-aq", "--no-trunc", "--filter", "name=^/" + name + "$"]
        ids = command(query).stdout.split()
        if not ids:
            operation = "label=com.vulnops.live.operation=" + record["id"]
            if command(["docker", "ps", "-aq", "--no-trunc", "--filter", operation]).stdout.strip():
                raise RuntimeError("recorded live probe changed name")
            return
        if len(ids) != 1 or record.get("container", ids[0]) != ids[0]:
            raise RuntimeError("live probe identity changed")
        info, = json.loads(command(["docker", "container", "inspect", ids[0]]).stdout)
        labels = info["Config"]["Labels"]
        if (info["Name"] != "/" + name or info["Id"] != ids[0]
                or labels.get("com.vulnops.live.probe") != "true"
                or labels.get("com.vulnops.live.run") != record["assignment"]
                or labels.get("com.vulnops.live.operation") != record["id"]):
            raise RuntimeError("live probe has a different owner")
        command(["docker", "rm", "-f", ids[0]], timeout=60)
        if command(query).stdout.strip():
            raise RuntimeError("live probe remains")

    def remove_probes(self, run):
        # Older leases predate the per-operation cleanup record.
        query = ["docker", "ps", "-aq", "--no-trunc", "--filter", "label=com.vulnops.live.probe=true",
                 "--filter", "label=com.vulnops.live.run=" + run]
        ids = command(query).stdout.split()
        if ids:
            command(["docker", "rm", "-f", *ids], timeout=60)
        if command(query).stdout.strip():
            raise RuntimeError("live replay containers remain")

    def start(self, engine, *, cancelled=lambda: False, guard=None):
        def before_launch():
            if cancelled():
                raise InterruptedError("cancelled before live service launch")
            if self.verify_network().get("Containers"):
                raise RuntimeError("live bridge already in use")
            self.assert_no_foreign_workers(check_names=engine == "artex")

        before_launch()
        self.firewall()
        self.active_engine = engine
        if engine == "strix":
            self.strix = self.client(engine)
            self.strix.health()
            return self.strix
        if engine == "artex":
            # Pin the runner to the inspected local image even if a tag moves.
            self.values["ARTEX_CONTROLLER_IMAGE"] = prepare_artex(self.pins, "controller", offline=True)["Id"]
            self.values["ARTEX_WORKER_IMAGE"] = prepare_artex(self.pins, "worker", offline=True)["Id"]
            self.values["ARTEX_EGRESS_PROXY_IMAGE"] = prepare_artex(self.pins, "proxy", offline=True)["Id"]
        if self.is_running(engine) or (guard and any(self.is_running(name) for name in self.dependencies(engine))):
            raise RuntimeError("a live service is already running")
        self.configure_files()
        before_launch()
        self.compose("up", "-d", "--wait", "--wait-timeout", "180", engine, timeout=240)
        self.verify_service(engine)
        client = self.client(engine)
        # ARTEX exposes its build identity only to an authenticated session.
        client.authenticate()
        health = client.health()
        if str(health.get("version", "")).lstrip("v") != self.pins[engine]["version"].lstrip("v"):
            raise RuntimeError(f"{engine} health version differs from the integration lock")
        tasks = client.tasks()
        verify_idle_tasks(tasks)
        # Never pause unrelated tasks during bootstrap. Restart the dedicated
        # service to retire old subprocesses before admitting any traffic.
        if tasks or (engine == "artex" and self.worker_inventory()[0]):
            self.compose("stop", "-t", "20", *([engine, "artex-runner"] if engine == "artex" else [engine]), timeout=90)
            if engine == "artex":
                self.remove_workers()
            before_launch()
            self.compose("up", "-d", "--wait", "--wait-timeout", "180", engine, timeout=240)
            self.verify_service(engine)
            client = self.client(engine)
            client.authenticate()
            verify_idle_tasks(client.tasks())
        if guard:
            services = {}
            for name in (engine, *self.dependencies(engine)):
                identity, = self.service_ids(name)
                services[name] = identity
            live_cleanup.update(self.state, guard, services=services)
        client.prepare_settings()
        return client

    @staticmethod
    def dependencies(engine):
        return ("artex-runner", "artex-db") if engine == "artex" else ("antifox-db",)

    def record_traffic(self, task_id):
        if not re.fullmatch(r"[1-9][0-9]*", str(task_id)):
            raise ValueError("invalid ARTEX recorder task")
        # No worker access to controller ports or the audit bind. The relay
        # lives inside the one supervised controller and exits with it.
        script = (WORKER_DIR / "recorder.py").read_text()
        self.compose("exec", "-T", "-d", "artex", "python3", "-I", "-B", "-c", script, str(task_id))
        self.compose("exec", "-T", "artex", "python3", "-I", "-B", "-c", script, str(task_id), "check")

    def worker_prefix(self):
        guard = live_cleanup.pending(self.state)
        return PREFIX + guard["id"] + "-" if guard else PREFIX

    def worker_inventory(self, *, bridge_only=False):
        ids = command(["docker", "ps", "-aq", "--no-trunc", "--filter", "label=artex.managed_by=artex-runner"]).stdout.split()
        if not ids:
            return [], []
        rows = json.loads(command(["docker", "container", "inspect", *ids]).stdout)
        if sorted(row["Id"] for row in rows) != sorted(ids):
            raise RuntimeError("ARTEX container inventory changed during inspection")
        own, foreign = [], []
        prefix = self.worker_prefix()
        roots = {"worker": ("tasks", "/workspace"), "egress-proxy": ("egress-audit", "/audit")}
        for row in rows:
            networks = row.get("NetworkSettings", {}).get("Networks", {})
            labels = row.get("Config", {}).get("Labels") or {}
            task = labels.get("artex.task", "")
            component = labels.get("artex.component")
            ours = False
            if (labels.get("artex.managed_by") == "artex-runner" and component in roots
                    and re.fullmatch(RUNNER_TASK_ID, task) and prefix + task in networks):
                directory, destination = roots[component]
                source = str(self.state / "artex/data" / directory / task)
                ours = any(m.get("Source") == source and m.get("Destination") == destination
                           for m in row.get("Mounts", []))
                if bridge_only:
                    # A worker is recoverable by the supervisor but may never
                    # attach directly to egress. Only its proxy can do that.
                    ours = (ours and component == "egress-proxy" and set(networks) == {prefix + task, NETWORK}
                            and self.network_id and networks[NETWORK].get("NetworkID") == self.network_id)
            (own if ours else foreign).append(row["Id"])
        return own, foreign

    def assert_no_foreign_workers(self, *, check_names=True):
        own, foreign = self.worker_inventory()
        if foreign:
            raise RuntimeError("another ARTEX runner owns containers on this Docker daemon")
        if not check_names:
            return
        # The pinned runner tries to remove these names before creating them.
        # Include stopped and unlabelled containers for refusal only. Never
        # pass IDs from this query to recovery, adoption or removal.
        rows = command(["docker", "ps", "-a", "--no-trunc", "--filter", "name=artex-",
                        "--format", "{{.ID}} {{.Names}}"]).stdout
        for row in rows.splitlines():
            identity, names = row.split(maxsplit=1)
            if identity not in own and any(RUNNER_NAME.fullmatch(n.strip().removeprefix("/")) for n in names.split(",")):
                raise RuntimeError("foreign container occupies an ARTEX worker or egress name")

    def remove_workers(self):
        own, _ = self.worker_inventory()
        if own:
            command(["docker", "rm", "-f", *own], timeout=60)
        networks = command(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
        prefix = self.worker_prefix()
        for name in networks:
            if prefix != PREFIX and name.startswith(prefix):
                info = json.loads(command(["docker", "network", "inspect", name]).stdout)[0]
                if info.get("Labels", {}).get("artex.managed_by") == "artex-runner" and not info.get("Containers"):
                    command(["docker", "network", "rm", info["Id"]])

    def cleanup(self, engine, client=None, task_id=None):
        self.active_engine = None
        errors = []
        try:
            self.firewall()
        except Exception as exc:
            errors.append(safe_text(str(exc), 300))
        if engine == "strix":
            controller = client or self.strix or self.client(engine)
            guard = live_cleanup.pending(self.state)
            if guard and controller.active and controller.active["run"] != guard["assignment"]:
                raise RuntimeError("foreign Strix controller")
            controller.close()
            self.strix = None
            self.firewall()
            if errors:
                raise RuntimeError("live-engine cleanup failed: " + "; ".join(errors))
            return
        names = [engine, *self.dependencies(engine)]
        for name in names:
            try:
                running = self.service_ids(name)
                if running:
                    command(["docker", "stop", "-t", "20", *running], check=False, timeout=90)
                    remaining = self.service_ids(name)
                    if remaining and set(remaining) <= set(running):
                        command(["docker", "rm", "-f", *remaining], timeout=60)
                if self.service_ids(name):
                    errors.append(name + " is still running")
            except Exception as exc:
                errors.append(safe_text(str(exc), 300))
        if engine == "artex":
            try:
                self.remove_workers()
                if self.worker_inventory()[0]:
                    errors.append("ARTEX task containers remain")
            except Exception as exc:
                errors.append(safe_text(str(exc), 300))
        if errors:
            raise RuntimeError("live-engine cleanup failed: " + "; ".join(errors))

    def disk_check(self, minimum=0):
        free = shutil.disk_usage(self.state).free
        if free < minimum * (1 << 30):
            raise RuntimeError(f"live-engine storage has {free / (1 << 30):.1f} GiB free; {minimum} GiB required")
        return round(free / (1 << 30), 2)

    def install_units(self):
        source = ROOT / "deploy/live-engines"
        for name in ("vulnops-live-firewall.service", "vulnops-live-recover.service", "vulnops-live-recover.timer"):
            path = Path("/etc/systemd/system") / name
            path.write_text((source / name).read_text().replace("/opt/vulnops", str(ROOT)))
            path.chmod(0o644)
        directory = Path("/etc/systemd/system/docker.service.d")
        directory.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / "docker-ordering.conf", directory / "vulnops-live.conf")
        command(["systemctl", "daemon-reload"])
        command(["systemctl", "enable", "--now", "vulnops-live-firewall.service"])
        command(["systemctl", "enable", "--now", "vulnops-live-recover.timer"])

    def install(self, progress=lambda message: None, *, offline=False):
        if platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"} or os.geteuid() != 0:
            raise RuntimeError("live engines require root on Linux AMD64")
        self.configure_files()
        pin = self.pins["compose"]
        current = command(["docker", "compose", "version", "--short"], check=False)
        if current.returncode or current.stdout.strip().lstrip("v") != pin["version"].lstrip("v"):
            if offline:
                raise RuntimeError("missing pinned Compose plugin in offline image")
            path = Path("/usr/local/lib/docker/cli-plugins/docker-compose")
            path.parent.mkdir(parents=True, exist_ok=True)
            with urlopen(pin["url"], timeout=60) as response:
                data = response.read(64 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != pin["sha256"]:
                raise RuntimeError("Compose download checksum mismatch")
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.chmod(0o755)
            tmp.replace(path)
        if command(["docker", "compose", "version", "--short"]).stdout.strip().lstrip("v") != pin["version"].lstrip("v"):
            raise RuntimeError("a different Compose plugin takes precedence over the pinned installation")
        live_strix.install(self.state, self.pins["strix"], offline=offline)
        self.install_units()
        command(["systemctl", "enable", "--now", "docker"], timeout=60)
        self.provision_network()
        self.firewall()
        self.compose("config", "--quiet")
        sizes = {}
        for name, pin in self.pins.items():
            if not isinstance(pin, dict) or "image" not in pin:
                continue
            self.disk_check()
            inspect = ["docker", "image", "inspect", pin["image"]]
            cached = command(inspect, check=False)
            if cached.returncode:
                if offline:
                    raise RuntimeError("missing cached image: " + name)
                progress("Pulling " + name)
                command(["docker", "pull", "--platform", "linux/amd64", pin["image"]], timeout=1800)
                cached = command(inspect)
            image = json.loads(cached.stdout)[0]
            if (image["Os"], image["Architecture"]) != ("linux", "amd64"):
                raise RuntimeError("incorrect image platform: " + name)
            sizes[name] = image["Size"]
            if name != "strix" and pin.get("revision") and image.get("Config", {}).get("Labels", {}).get("org.opencontainers.image.revision") != pin["revision"]:
                raise RuntimeError(name + " image revision differs from lock")
        for component in ARTEX_RECIPES:
            sizes[f"artex-{component}-prepared"] = prepare_artex(self.pins, component, offline=offline)["Size"]
        return {"free_disk_gib": self.disk_check(), "expanded_image_bytes": sizes,
                "compose": command(["docker", "compose", "version", "--short"]).stdout.strip()}
