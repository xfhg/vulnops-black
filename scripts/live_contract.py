"""Shared, deterministic contracts for explicitly requested live engines."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import tomllib
import warnings
from uuid import uuid4
from urllib.parse import urlsplit, urlunsplit

from artifact_policy import DEFAULT_ARTIFACT_LIMIT, publication_content_error
from dossier_contract import validate_publication_schema
from remediation_common import atomic_json as atomic_json

ROOT = Path(__file__).resolve().parents[1]
PAIR = ("artex", "antifox")
ENGINES = (*PAIR, "strix")
DEFAULTS = {"default_engine": "antifox", "scope": "context/live-scope.json", "timeout_seconds": 0,
            "min_free_disk_gib": 0, "poll_seconds": 5, "artex_api_security": False,
            "artex_planner_guidance": "baseline"}
NEVER = tuple(ipaddress.ip_network(x) for x in ("169.254.169.254/32", "fd00:ec2::254/128"))
_spec = importlib.util.spec_from_file_location("live_redactor", ROOT / "scripts/redact-output.py")
_redactor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_redactor)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


_SECRET_NAME = r"(?:password|passwd|secret|api[_-]?key|token|authorization|cookie|credentials?)"
_SENSITIVE = re.compile(_SECRET_NAME + r"$", re.I)
_EMBEDDED = re.compile(_SECRET_NAME + r"""["']\s*:""", re.I)
_QUOTED_SECRET = re.compile(
    rf"""({_SECRET_NAME}[ \t]*[=:][ \t]*)(["'])(?:\\.|(?!\2)[^\\])*(?:\2|\\?\Z)""", re.I | re.S)
# Match any scheme in HTTP transcripts and shell headers. In running text,
# distinguish quoted credentials from prose such as "missing authorization: ...".
_AUTH_HEADER = re.compile(
    r"((?:^|[^\w \t]|-H|header|request|response)[ \t]*authorization[ \t]*:|"
    r"(?-i:Authorization|AUTHORIZATION)[ \t]*:|"
    r"authorization[ \t]*:(?=[ \t]*(?:digest|token|apikey)\b))[^\r\n]*",
    re.I | re.M)


def sanitized(value):
    if isinstance(value, dict):
        return {key: "<redacted>" if _SENSITIVE.search(key) else sanitized(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitized(item) for item in value]
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                return sanitized(json.loads(value))
            except json.JSONDecodeError:
                pass
        # A partial JSON document or mixed HTTP transcript cannot be safely split.
        if _EMBEDDED.search(value.replace('\\"', '"')):
            return "<redacted>"
        value = _QUOTED_SECRET.sub(r"\1<redacted>", value)
        # A quoted request in a finding can carry inline headers or URL userinfo.
        value = re.sub(r"(?i)((?:set-)?cookie)[ \t]*:[^\r\n=]*=[^\r\n]*", r"\1: <redacted>", value)
        value = _AUTH_HEADER.sub(r"\1 <redacted>", value)
        value = re.sub(r"(://)[^/?#\s@]+@", r"\1<redacted>@", value)
        return _redactor.redact(value)
    return value


def safe_text(value, limit=None):
    value = sanitized(value)
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text.replace("\x00", "")[:limit]


def checked_json(path, limit=DEFAULT_ARTIFACT_LIMIT):
    path = Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
        raise ValueError(f"missing, unsafe, or oversized live artifact: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def operator_files(root):
    """Only private engine state needs privilege. The supervisor is single-threaded."""
    if os.geteuid() != 0:
        yield
        return
    owner = (Path(root) / "work").stat()
    if owner.st_uid == 0:
        if Path(root) == ROOT:
            raise ValueError("the audit operator must own work/")
        yield
        return
    if int(os.environ.get("SUDO_UID", "0")) not in (0, owner.st_uid):
        raise ValueError("live operator identity mismatch")
    gid, groups = os.getegid(), os.getgroups()
    try:
        os.setgroups([])
        os.setegid(owner.st_gid)
        os.seteuid(owner.st_uid)
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)
        os.setgroups(groups)


def mirror_json(data, name, value, *, replay=False):
    """Anchor writable mirrors to the probe directory, including across renames."""
    if Path(name).name != name or name in {"", ".", ".."}:
        raise ValueError("invalid mirror filename")
    error = publication_content_error(value)
    if error:
        raise ValueError(error)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    with operator_files(data["harness_root"]):
        directory = os.open(data["workspace"], flags)
        try:
            if replay:
                try:
                    os.mkdir("replays", 0o700, dir_fd=directory)
                except FileExistsError:
                    pass
                child = os.open("replays", flags, dir_fd=directory)
                os.close(directory)
                directory = child
            temp = "." + uuid4().hex + ".tmp"
            fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, "w") as stream:
                    json.dump(value, stream, sort_keys=True, indent=2)
                    stream.write("\n")
                os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
            finally:
                try:
                    os.unlink(temp, dir_fd=directory)
                except FileNotFoundError:
                    pass
        finally:
            os.close(directory)


def config(root=ROOT, values=None):
    if values is None:
        path = Path(os.environ.get("VULNOPS_CONFIG_PATH", Path(root) / "config.toml"))
        values = tomllib.loads(path.read_text()).get("harness", {}).get("live", {}) if path.is_file() else {}
        if isinstance(values, dict) and values.get("timeout_seconds"):
            warnings.warn("harness.live.timeout_seconds no longer governs new live work", stacklevel=2)
        # Ignore the old example's stock limits on upgrade. Never rewrite a
        # prepared run or relax the deadline saved in its private receipt.
        if isinstance(values, dict) and values.get("timeout_seconds") == 1800 and values.get("min_free_disk_gib") == 8:
            del values["timeout_seconds"], values["min_free_disk_gib"]
    if not isinstance(values, dict) or set(values) - set(DEFAULTS):
        raise ValueError("unknown harness.live option")
    out = {**DEFAULTS, **values}
    if out["default_engine"] not in (*ENGINES, "both"):
        raise ValueError("harness.live.default_engine must be artex, antifox, strix, or both")
    if type(out["artex_api_security"]) is not bool:
        raise ValueError("harness.live.artex_api_security must be a boolean")
    if out["artex_planner_guidance"] not in ("baseline", "capabilities", "coordination", "combined"):
        raise ValueError("invalid harness.live.artex_planner_guidance")
    for key in ("timeout_seconds", "min_free_disk_gib", "poll_seconds"):
        minimum = 1 if key == "poll_seconds" else 0
        if type(out[key]) is not int or out[key] < minimum:
            raise ValueError(f"harness.live.{key} must be an integer >= {minimum}")
    if not isinstance(out["scope"], str) or not out["scope"].strip():
        raise ValueError("harness.live.scope must be a path")
    return out


def selected_engines(value):
    if value == "both":
        return list(PAIR)
    if value in ENGINES:
        return [value]
    if value == "direct":
        return []
    raise ValueError("engine must be direct, artex, antifox, strix, or both")


def host_name(raw):
    value = str(raw).rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    value = value.encode("idna").decode("ascii")
    if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")):
        raise ValueError("scope host must be an exact hostname or IP address")
    return value


def resolve(host):
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        return sorted({str(ipaddress.ip_address(row[4][0])) for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def port_ranges(ports):
    ranges = []
    for value in ports:
        start, end = (value, value) if type(value) is int else (value["start"], value["end"])
        if not 1 <= start <= end <= 65535:
            raise ValueError("invalid scope port range")
        ranges.append([start, end])
    return sorted({tuple(pair) for pair in ranges})


def compile_scope(value, resolver=resolve, *, check_only=False):
    validate_publication_schema(value, "live-scope.schema.json")
    out = {"schema_version": "2.0", "application": value["application"], "targets": [], "exclusions": []}
    resolved = {}
    for group in ("targets", "exclusions"):
        for item in value.get(group, []):
            row = {"protocol": item["protocol"], "ports": [list(pair) for pair in port_ranges(item["ports"])]}
            if "host" in item:
                row["host"] = host_name(item["host"])
                if row["host"] not in resolved:
                    try:
                        resolved[row["host"]] = resolver(row["host"])
                    except socket.gaierror:
                        if not check_only or group == "exclusions":
                            raise
                        resolved[row["host"]] = []
                addresses = resolved[row["host"]]
                if not addresses:
                    if check_only and group == "targets":
                        continue
                    raise ValueError(f"scope host has no addresses: {row['host']}")
                row["networks"] = sorted({str(ipaddress.ip_network(str(ipaddress.ip_address(x)), strict=False)) for x in addresses})
            else:
                row["cidr"] = str(ipaddress.ip_network(item["cidr"], strict=False))
                row["networks"] = [row["cidr"]]
            out[group].append(row)
    out["sha256"] = digest(out)
    return out


def scope_file(root, path=None):
    raw = Path(path or config(root)["scope"])
    if not raw.is_absolute():
        raw = Path(root) / raw
    if path or raw != Path(root) / DEFAULTS["scope"] or raw.exists() or raw.is_symlink():
        return raw
    return None


def load_scope(root=ROOT, path=None, *, target=None, application=None, check_only=False):
    """Keep legacy scopes authoritative. Derive a narrow allowlist for new setups."""
    raw = scope_file(root, path)
    target = target or {}
    name = target.get("application")
    if application and name and name != application:
        raise ValueError("context/target.json application differs from the selected audit")
    if raw or not target:
        value = checked_json(raw or Path(root) / DEFAULTS["scope"])
        if (name or application) and value.get("application") != (name or application):
            raise ValueError("target and legacy scope applications differ")
        if "exclusions" in target:
            value.setdefault("exclusions", []).extend(target["exclusions"])
        return compile_scope(value, check_only=check_only)
    routes = target["endpoints"]
    allow = []
    for endpoint in routes:
        p = urlsplit(endpoint["url"])
        if check_only and p.scheme not in {"http", "https"}:
            continue
        protocol, port = transport(p)
        if not port:
            raise ValueError("supply a port for " + p.scheme + " in context/target.json")
        entry = {"host": host_name(p.hostname), "protocol": protocol, "ports": [port]}
        if entry not in allow:
            allow.append(entry)
    return compile_scope({"application": application or name or routes[0].get("service"),
                          "targets": allow, "exclusions": target.get("exclusions", [])}, check_only=check_only)


def intake_resolver(scope):
    """Reuse even an exclusion's DNS answer and cache negative answers for this intake."""
    answers = {row["host"]: [str(ipaddress.ip_network(n).network_address) for n in row["networks"]]
               for group in ("targets", "exclusions") for row in scope[group] if "host" in row}

    def lookup(name):
        if name not in answers:
            try:
                answers[name] = resolve(name)
            except OSError:
                answers[name] = []
        return answers[name]

    return lookup


def scope_endpoints(scope, endpoints):
    """Resolve operator-declared routes once. No consumer of engine output gets a resolver."""
    admitted, leads = [], []
    lookup = intake_resolver(scope)
    for endpoint in endpoints:
        url = endpoint["url"]
        pins = allowed_addresses(scope, url, resolver=lookup)
        (admitted if pins else leads).append(endpoint)
        if pins:
            route = urlsplit(url)
            name = host_name(route.hostname)
            if name not in pins and not any(r.get("host") == name for r in scope["targets"]):
                # This exact name, transport, port and complete answer were already
                # permitted by a CIDR. Keep the CIDR itself for authorized discovery.
                protocol, port = transport(route)
                scope["targets"].append({"host": name, "protocol": protocol, "ports": [[port, port]],
                                         "networks": sorted({str(ipaddress.ip_network(ip)) for ip in pins})})
    scope["sha256"] = digest({k: v for k, v in scope.items() if k != "sha256"})
    if not admitted:
        raise ValueError("context/target.json has no starting route inside the declared live scope")
    return admitted, leads


def validate_compiled(scope):
    if not isinstance(scope, dict) or set(scope) != {"schema_version", "application", "targets", "exclusions", "sha256"}:
        raise ValueError("invalid compiled live scope")
    if scope["sha256"] != digest({k: v for k, v in scope.items() if k != "sha256"}):
        raise ValueError("live scope hash mismatch")
    source = {"application": scope["application"], "targets": [], "exclusions": []}
    saved = {}
    for group in ("targets", "exclusions"):
        for row in scope[group]:
            if set(row) not in ({"host", "protocol", "ports", "networks"}, {"cidr", "protocol", "ports", "networks"}):
                raise ValueError("invalid compiled scope target")
            key = "host" if "host" in row else "cidr"
            source[group].append({key: row[key], "protocol": row["protocol"], "ports": [{"start": a, "end": b} for a, b in row["ports"]]})
            if key == "host":
                saved[row[key]] = [str(ipaddress.ip_network(x).network_address) for x in row["networks"]]
    if compile_scope(source, resolver=lambda host: saved[host]) != scope:
        raise ValueError("noncanonical compiled live scope")
    return scope


def address_allowed(scope, address, protocol, port, *, hostname=None):
    """With a URL, a single matching rule must grant both name and transport."""
    address = ipaddress.ip_address(address)
    # A mapped IPv6 literal would use the IPv4 path and bypass IPv4 exclusions.
    if getattr(address, "ipv4_mapped", None) or any(address.version == net.version and address in net for net in NEVER):
        return False
    def matches(row):
        return row["protocol"] == protocol and any(a <= port <= b for a, b in row["ports"]) and any(
            address.version == net.version and address in net for net in map(ipaddress.ip_network, row["networks"]))
    return not any(matches(row) for row in scope["exclusions"]) and any(
        (hostname is None or row.get("host") == hostname or "cidr" in row) and matches(row)
        for row in scope["targets"])


def public_url(raw):
    p = urlsplit(str(raw))
    if not p.scheme or not p.hostname or p.username is not None or p.password is not None or re.search(r"[\s\\\x00-\x1f]", str(raw)):
        raise ValueError("expected a network URL without credentials")
    if p.port == 0:
        raise ValueError("invalid network port")
    return urlunsplit((p.scheme.lower(), p.netloc, p.path, "", ""))


def transport(p):
    protocol = "udp" if p.scheme.lower() == "udp" else "tcp"
    return protocol, p.port or {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(p.scheme.lower())


def allowed_addresses(scope, raw, resolver=None):
    """Return the approved pins so clients never resolve a checked name again."""
    p = urlsplit(public_url(raw))
    protocol, port = transport(p)
    if port is None:
        return []
    host = host_name(p.hostname)
    for row in scope["exclusions"]:
        if row.get("host") == host and row["protocol"] == protocol and any(a <= port <= b for a, b in row["ports"]):
            return []
    known = sorted({str(ipaddress.ip_network(n).network_address) for row in scope["targets"]
                    if row.get("host") == host for n in row["networks"]})
    # Do not silently authorize another hostname that happens to share a target IP.
    if not any((row.get("host") == host or "cidr" in row) and row["protocol"] == protocol and
               any(a <= port <= b for a, b in row["ports"]) for row in scope["targets"]):
        return []
    try:
        # IP literals are already their complete answer, even with a custom resolver.
        try:
            literal = str(ipaddress.ip_address(host))
        except ValueError:
            literal = None
        addresses = known or ([literal] if literal else list(resolver(host)) if resolver else [])
        if addresses and all(isinstance(ip, str) and address_allowed(scope, ip, protocol, port, hostname=host)
                             for ip in addresses):
            return addresses
    except (OSError, ValueError, TypeError):
        return []
    return []


def url_allowed(scope, raw, resolver=None):
    return bool(allowed_addresses(scope, raw, resolver))


def native_scope(scope):
    """Native lists have no ports. Leave partial denials to the host firewall."""
    def covers(deny, target):
        return deny["protocol"] == target["protocol"] and all(
            any(lo <= a and b <= hi for lo, hi in deny["ports"]) for a, b in target["ports"])

    targets = []
    partial = set()
    for row in scope["targets"]:
        networks = list(map(ipaddress.ip_network, row["networks"]))
        for i, deny in enumerate(scope["exclusions"]):
            blocked = list(map(ipaddress.ip_network, deny["networks"]))
            if covers(deny, row):
                if all(any(n.version == b.version and n.subnet_of(b) for b in blocked) for n in networks):
                    break
            elif any(n.version == b.version and n.overlaps(b) for n in networks for b in blocked):
                partial.add(i)
        else:
            targets.append(row)
    return {"targets": targets, "exclusions": [r for i, r in enumerate(scope["exclusions"]) if i not in partial]}


def intercept_rules(scope):
    rules = []
    native = native_scope(scope)
    for group, action in (("exclusions", "block"), ("targets", "allow")):
        for row in native[group]:
            if "host" in row:
                try:
                    ipaddress.ip_address(row["host"])
                    kind = "exact_ip"
                except ValueError:
                    kind = "exact_domain"
                entries = [(kind, row["host"])]
                if group == "targets":
                    entries += [("cidr", network) for network in row["networks"]]
            else:
                entries = [("cidr", row["cidr"])]
            rules.extend({"enabled": True, "action": action, "kind": kind, "pattern": value,
                          "note": "VulnOps scope " + scope["sha256"][:12]} for kind, value in entries)
    return list({(x["action"], x["kind"], x["pattern"]): x for x in rules}.values())


def locks():
    return checked_json(ROOT / "deploy/live-engines/images.lock.json")


def checked_publication(value, schema, definition=None):
    error = publication_content_error(value)
    if error:
        raise ValueError(error)
    validate_publication_schema(value, schema, definition)
    return value
