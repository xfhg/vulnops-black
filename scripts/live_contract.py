"""Shared, deterministic contracts for explicitly requested live engines."""
from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import tomllib
from urllib.parse import urlsplit, urlunsplit

from artifact_policy import DEFAULT_ARTIFACT_LIMIT, publication_content_error
from dossier_contract import validate_publication_schema
from remediation_common import atomic_json

ROOT = Path(__file__).resolve().parents[1]
PAIR = ("artex", "antifox")
ENGINES = (*PAIR, "decepticon")
DEFAULTS = {"default_engine": "artex", "scope": "context/live-scope.json", "timeout_seconds": 1800,
            "min_free_disk_gib": 8, "poll_seconds": 5}
NEVER = tuple(ipaddress.ip_network(x) for x in ("169.254.169.254/32", "fd00:ec2::254/128"))
_spec = importlib.util.spec_from_file_location("live_redactor", ROOT / "scripts/redact-output.py")
_redactor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_redactor)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def safe_text(value, limit=12000):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return _redactor.redact(text[:limit]).replace("\x00", "")


def checked_json(path, limit=DEFAULT_ARTIFACT_LIMIT):
    path = Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
        raise ValueError(f"missing, unsafe, or oversized live artifact: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


def config(root=ROOT, values=None):
    if values is None:
        path = Path(os.environ.get("VULNOPS_CONFIG_PATH", Path(root) / "config.toml"))
        values = tomllib.loads(path.read_text()).get("harness", {}).get("live", {}) if path.is_file() else {}
    if not isinstance(values, dict) or set(values) - set(DEFAULTS):
        raise ValueError("unknown harness.live option")
    out = {**DEFAULTS, **values}
    if out["default_engine"] not in (*ENGINES, "both"):
        raise ValueError("harness.live.default_engine must be artex, antifox, decepticon, or both")
    for key, low, high in (("timeout_seconds", 1, 1800), ("min_free_disk_gib", 8, 1024), ("poll_seconds", 1, 60)):
        if type(out[key]) is not int or not low <= out[key] <= high:
            raise ValueError(f"harness.live.{key} must be {low}..{high}")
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
    raise ValueError("engine must be direct, artex, antifox, decepticon, or both")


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


def compile_scope(value, resolver=resolve):
    validate_publication_schema(value, "live-scope.schema.json")
    out = {"schema_version": "2.0", "application": value["application"], "targets": [], "exclusions": []}
    resolved = {}
    for group in ("targets", "exclusions"):
        for item in value.get(group, []):
            row = {"protocol": item["protocol"], "ports": [list(pair) for pair in port_ranges(item["ports"])]}
            if "host" in item:
                row["host"] = host_name(item["host"])
                if row["host"] not in resolved:
                    resolved[row["host"]] = resolver(row["host"])
                addresses = resolved[row["host"]]
                if not addresses:
                    raise ValueError(f"scope host has no addresses: {row['host']}")
                row["networks"] = sorted({str(ipaddress.ip_network(str(ipaddress.ip_address(x)), strict=False)) for x in addresses})
            else:
                row["cidr"] = str(ipaddress.ip_network(item["cidr"], strict=False))
                row["networks"] = [row["cidr"]]
            out[group].append(row)
    out["sha256"] = digest(out)
    return out


def load_scope(root=ROOT, path=None, *, target=None, application=None):
    """Keep legacy scopes authoritative. Derive a narrow allowlist for new setups."""
    raw = Path(path or config(root)["scope"])
    if not raw.is_absolute():
        raw = Path(root) / raw
    target = target or {}
    name = target.get("application")
    if application and name and name != application:
        raise ValueError("context/target.json application differs from the selected audit")
    if path or raw != Path(root) / DEFAULTS["scope"] or raw.exists() or raw.is_symlink() or not target:
        value = checked_json(raw)
        if name and value.get("application") != name:
            raise ValueError("target and legacy scope applications differ")
        if "exclusions" in target:
            value.setdefault("exclusions", []).extend(target["exclusions"])
        return compile_scope(value)
    routes = target["endpoints"]
    allow = []
    for endpoint in routes:
        p = urlsplit(endpoint["url"])
        protocol, port = transport(p)
        if not port:
            raise ValueError("supply a port for " + p.scheme + " in context/target.json")
        entry = {"host": host_name(p.hostname), "protocol": protocol, "ports": [port]}
        if entry not in allow:
            allow.append(entry)
    return compile_scope({"application": application or name or routes[0].get("service"),
                          "targets": allow, "exclusions": target.get("exclusions", [])})


def scope_endpoints(scope, endpoints):
    admitted, leads = [], []
    for endpoint in endpoints:
        (admitted if url_allowed(scope, endpoint["url"]) else leads).append(endpoint)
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


def address_allowed(scope, address, protocol, port):
    address = ipaddress.ip_address(address)
    # A mapped IPv6 literal would use the IPv4 path and bypass IPv4 exclusions.
    if getattr(address, "ipv4_mapped", None) or any(address.version == net.version and address in net for net in NEVER):
        return False
    def matches(row):
        return row["protocol"] == protocol and any(a <= port <= b for a, b in row["ports"]) and any(
            address.version == net.version and address in net for net in map(ipaddress.ip_network, row["networks"]))
    return not any(matches(row) for row in scope["exclusions"]) and any(matches(row) for row in scope["targets"])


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


def allowed_addresses(scope, raw, resolver=resolve):
    """Return the approved pins so clients never resolve a checked name again."""
    p = urlsplit(public_url(raw))
    protocol, port = transport(p)
    if port is None:
        return []
    host = host_name(p.hostname)
    for row in scope["exclusions"]:
        if row.get("host") == host and row["protocol"] == protocol and any(a <= port <= b for a, b in row["ports"]):
            return []
    known = [str(ipaddress.ip_network(n).network_address) for row in scope["targets"] if row.get("host") == host for n in row["networks"]]
    # Do not silently authorize another hostname that happens to share a target IP.
    if not any((row.get("host") == host or "cidr" in row) and row["protocol"] == protocol and
               any(a <= port <= b for a, b in row["ports"]) for row in scope["targets"]):
        return []
    try:
        addresses = known or resolver(host)
    except (OSError, ValueError):
        return []
    return addresses if all(address_allowed(scope, address, protocol, port) for address in addresses) else []


def url_allowed(scope, raw, resolver=resolve):
    return bool(allowed_addresses(scope, raw, resolver))


def intercept_rules(scope):
    rules = []
    for group, action in (("exclusions", "block"), ("targets", "allow")):
        for row in scope[group]:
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
