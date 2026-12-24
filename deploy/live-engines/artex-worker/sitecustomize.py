"""Only in the isolated worker. Route stdlib TCP connections via the task proxy."""
import http.client
import os
import socket
from urllib.parse import urlsplit

_proxy = urlsplit(os.environ.get("HTTP_PROXY", ""))
_local = {"localhost", "127.0.0.1", "::1", _proxy.hostname}
_direct = socket.create_connection
_http_connect = http.client.HTTPConnection.connect
_putrequest = http.client.HTTPConnection.putrequest


def _plain_http(conn):
    # urllib and Requests already address the proxy. Leave TLS and subclasses alone.
    return type(conn) is http.client.HTTPConnection and conn.host not in _local and not conn._tunnel_host


def _connect_http(conn):
    if _plain_http(conn):
        conn.sock = _direct((_proxy.hostname, _proxy.port), conn.timeout, conn.source_address)
    else:
        _http_connect(conn)


def _request(conn, method, url, *args, **kwargs):
    if _plain_http(conn):
        # Send absolute-form HTTP to the recorder, including on reused connections.
        host = conn.host.encode("idna").decode("ascii")
        authority = f"[{host}]" if ":" in host else host
        if conn.port != 80:
            authority += f":{conn.port}"
        if not url or url.startswith("/"):
            url = f"http://{authority}{url or '/'}"
        target = urlsplit(url)
        if (target.scheme != "http" or target.hostname != host.lower() or target.username is not None
                or (target.port if target.port is not None else 80) != conn.port):
            raise http.client.InvalidURL("HTTP request target differs from the connection")
    return _putrequest(conn, method, url, *args, **kwargs)


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *, all_errors=False):
    host, port = address
    if host in _local:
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
    http.client.HTTPConnection.connect = _connect_http
    http.client.HTTPConnection.putrequest = _request
