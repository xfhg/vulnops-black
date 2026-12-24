"""Per-run Docker endpoint for the Strix CLI. Never mount the host daemon socket."""
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import threading
from urllib.parse import unquote, urlsplit

from live_contract import allowed_addresses, host_name

LABEL = "com.vulnops.live.strix"


def sandbox_hosts(scope, endpoints):
    """Pin named targets and DNS endpoints admitted by a legacy CIDR scope."""
    hosts = {row["host"] + ":" + str(ipaddress.ip_network(net).network_address)
             for row in scope["targets"] for net in row["networks"]
             if row.get("host") and row["host"] != str(ipaddress.ip_network(net).network_address)}
    for endpoint in endpoints:
        url = endpoint["url"]
        name = host_name(urlsplit(url).hostname)
        hosts.update(f"{name}:{ip}" for ip in allowed_addresses(scope, url) if name != ip)
    return sorted(hosts)


def sandbox(request, image, network, run, hosts):
    """Build the daemon request from trusted defaults. No passthrough of HostConfig."""
    config = request["HostConfig"]
    if (request["Image"] != image or config["NetworkMode"] != network
            or request["Labels"]["strix-run-id"] != run
            or request["Cmd"] != ["tail", "-f", "/dev/null"] or request.get("Volumes")
            or any(config.get(k) for k in ("Binds", "Mounts", "Privileged", "Devices", "PortBindings", "SecurityOpt"))
            or set(config.get("CapAdd", [])) - {"NET_RAW", "NET_ADMIN"}):
        raise ValueError("unexpected Strix sandbox")
    # Preserve the release's in-sandbox Caido settings and rotation policy.
    # No host mounts means no host identity, host-gateway alias or provider env.
    proxy = "http://127.0.0.1:48080"
    env = ["PYTHONUNBUFFERED=1", "http_proxy=" + proxy, "https_proxy=" + proxy,
           "ALL_PROXY=" + proxy, "NO_PROXY=localhost,127.0.0.1"]
    host = {"NetworkMode": network, "Dns": ["127.0.0.1"], "ExtraHosts": hosts,
            "CapAdd": config.get("CapAdd", [])}
    log = config.get("LogConfig")
    if log and log.get("Type") == "json-file" and set(log["Config"]) <= {"max-size", "max-file"}:
        host["LogConfig"] = {"Type": "json-file", "Config": log["Config"]}
    return {"Image": image, "Cmd": request["Cmd"], "Env": env, "Labels": {LABEL: run, "strix-run-id": run},
            "HostConfig": host}


class Handler(BaseHTTPRequestHandler):
    rbufsize = 0  # Do not prefetch stream bytes after the HTTP upgrade.

    def log_message(self, *_):
        pass

    def dispatch(self):
        self.close_connection = True
        try:
            self.forward()
        except (ValueError, KeyError, TypeError, AttributeError):
            self.send_error(403)
        except OSError:
            pass  # The SDK may close a streaming exec early.

    def forward(self):
        server = self.server
        raw = urlsplit(self.path)
        path = re.sub(r"^/v[0-9.]+/", "/", unquote(raw.path))
        method = self.command
        if not self.path.startswith("/") or self.headers.get("Transfer-Encoding"):
            raise ValueError()
        size = int(self.headers.get("Content-Length", 0))
        if size < 0:
            raise ValueError()
        body = bytearray()
        while len(body) < size:
            block = self.rfile.read(min(65536, size - len(body)))
            if not block:
                raise ValueError()
            body.extend(block)
        register = None
        container = re.fullmatch(r"/containers/([0-9a-f]{64})(?:/(json|exec|archive|start|kill|stop|wait|logs|resize|top|stats))?", path)
        action = re.fullmatch(r"/exec/([0-9a-f]{64})/(start|json|resize)", path)
        if path == "/containers/create" and method == "POST":
            body = json.dumps(sandbox(json.loads(body), server.image, server.network, server.run, server.hosts)).encode()
            register = server.containers
        elif method in ("HEAD", "GET") and path in ("/version", "/_ping", "/images/" + server.image + "/json"):
            pass
        elif container and container[1] in server.containers:
            if container[2] == "exec":
                if method != "POST":
                    raise ValueError()
                spec = json.loads(body)
                if spec.get("Privileged"):
                    raise ValueError()
                body = json.dumps({key: spec[key] for key in ("Cmd", "AttachStdin", "AttachStdout", "AttachStderr",
                                    "Tty", "WorkingDir", "Env", "User", "DetachKeys") if key in spec}).encode()
                register = server.execs
            elif container[2] != "archive" and body:
                raise ValueError()
        elif not action or action[1] not in server.execs:
            raise ValueError()
        upgrade = self.headers.get("Upgrade", "").lower() == "tcp"
        if upgrade and (not action or action[2] != "start" or method != "POST"):
            raise ValueError()
        headers = ["Host: docker", "Content-Length: " + str(len(body)), "Connection: " + ("Upgrade" if upgrade else "close")]
        if upgrade:
            headers.append("Upgrade: tcp")
        if body:
            headers.append("Content-Type: application/" + ("x-tar" if container and container[2] == "archive" else "json"))
        # Teardown waits for admitted creates before searching for workers.
        lock = server.creation if register is server.containers else nullcontext()
        with lock, socket.socket(socket.AF_UNIX) as daemon:
            if server.closing:
                raise ValueError()
            daemon.connect("/run/docker.sock")
            daemon.sendall((method + " " + self.path + " HTTP/1.1\r\n" + "\r\n".join(headers) + "\r\n\r\n").encode() + body)
            if register is not None:
                reply = b"".join(iter(lambda: daemon.recv(65536), b""))
                match = re.search(rb'"Id"\s*:\s*"([0-9a-f]{64})"', reply)
                if match and reply.startswith(b"HTTP/1.1 201 "):
                    register.add(match[1].decode())
                self.connection.sendall(reply)
            elif upgrade:
                # Do not forward client bytes until Docker has switched from HTTP
                # to the stream of a sandbox exec owned by this invocation.
                response = bytearray()
                while b"\r\n\r\n" not in response:
                    packet = daemon.recv(65536)
                    if not packet:
                        return
                    response.extend(packet)
                self.connection.sendall(response)
                peers = [daemon, self.connection] if response.startswith(b"HTTP/1.1 101 ") else [daemon]
                while True:
                    for source in select.select(peers, [], [])[0]:
                        dest = self.connection if source is daemon else daemon
                        chunk = source.recv(65536)
                        if chunk:
                            dest.sendall(chunk)
                        elif source is daemon:
                            return
                        else:
                            peers.remove(source)
                            dest.shutdown(socket.SHUT_WR)
            else:
                while chunk := daemon.recv(65536):
                    self.connection.sendall(chunk)

    do_GET = do_POST = do_HEAD = do_DELETE = do_PUT = dispatch


@contextmanager
def endpoint(path, uid, image, network, run, hosts):
    with socketserver.ThreadingUnixStreamServer(str(path), Handler) as server:
        server.daemon_threads = True
        server.run, server.hosts, server.image, server.network = run, hosts, image, network
        server.containers, server.execs = set(), set()
        server.creation, server.closing = threading.Lock(), False
        os.chown(path, uid, uid)
        path.chmod(0o600)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield
        finally:
            server.shutdown()
            with server.creation:
                server.closing = True
