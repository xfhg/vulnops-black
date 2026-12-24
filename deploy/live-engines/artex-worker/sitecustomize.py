"""Only in the isolated worker. Route stdlib TCP connections via the task proxy."""
import http.client
import os
import socket
from urllib.parse import urlsplit

_proxy = urlsplit(os.environ.get("HTTP_PROXY", ""))
_direct = socket.create_connection


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *, all_errors=False):
    host, port = address
    if host in {"localhost", "127.0.0.1", "::1", _proxy.hostname}:
        return _direct(address, timeout, source_address, all_errors=all_errors)
    # CONNECT preserves Host, TLS peer verification and the original request path.
    # A refused tunnel is final. No direct fallback is allowed.
    tunnel = http.client.HTTPConnection(_proxy.hostname, _proxy.port,
                                        timeout=timeout, source_address=source_address)
    tunnel.set_tunnel(host, port)
    tunnel.connect()
    return tunnel.sock


if _proxy.scheme == "http" and _proxy.hostname and _proxy.port:
    socket.create_connection = _connect
