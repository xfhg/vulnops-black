"""Report HTTP reachability only. Never open an agent session or a finding."""
import argparse
import http.client
import signal
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

from live_contract import ROOT, allowed_addresses, host_name, intake_resolver, load_scope, transport
from live_intake import assert_idle, inventory, target_config


def status(url, address):
    parts = urlsplit(url)
    host = host_name(parts.hostname)
    _, port = transport(parts)
    route = parts.path or "/"
    if parts.query:
        route += "?" + parts.query
    # Keep Host and TLS identity while connecting only to an approved numeric IP.
    connection = http.client.HTTPConnection(host, port, timeout=3)
    connection.auto_open = False
    try:
        connection.sock = socket.create_connection((address, port), timeout=3)
        if parts.scheme == "https":
            connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=host)
        connection.request("GET", route, headers={"Connection": "close"})
        with connection.getresponse() as response:
            return response.status
    finally:
        connection.close()


def check(root, scope_path=None):
    assert_idle(root)
    target = target_config(root, require_source=False)
    source = inventory(root, optional=True)
    scope = None
    success = True
    for index, endpoint in enumerate(target["endpoints"], 1):
        url = endpoint["url"]
        label = f"Endpoint {index}"
        if urlsplit(url).scheme not in {"http", "https"}:
            print(label, "skipped (HTTP or HTTPS only)", flush=True)
            success = False
            continue
        if scope is None:
            scope = load_scope(root, scope_path, target=target, application=source["application_id"] if source else None,
                               check_only=True)
            lookup = intake_resolver(scope)
        pins = allowed_addresses(scope, url, resolver=lookup)
        if not pins:
            print(label, "blocked by scope or unresolved", flush=True)
            success = False
            continue
        start = time.monotonic()
        try:
            code = status(url, pins[0])
            result = f"HTTP {code}"
            success &= 200 <= code < 300
        except (OSError, http.client.HTTPException, ValueError) as error:
            # Exceptions may contain a request URL or a raw server response.
            result = type(error).__name__
            success = False
        elapsed = (time.monotonic() - start) * 1000
        print(label, result, f"({elapsed:.1f} ms)", flush=True)
    return success


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scope")
    options = parser.parse_args()

    def expired(*_):
        sys.exit("Endpoint check exceeded the 8 second budget.")

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(8)
    try:
        sys.exit(0 if check(ROOT, options.scope) else 1)
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.exit(f"Check target.json, scope and audit state ({type(error).__name__}).")
