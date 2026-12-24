"""A single live run may use the audit operator's OMP Chat Completions route."""
from __future__ import annotations

from concurrent.futures import Future
from contextlib import contextmanager
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
import threading

CHAT = "/v1/chat/completions"
MAX_BODY = 8 * 1024 * 1024


class Replies:
    """OMP multiplexes requests on one pipe and replies in completion order."""

    def __init__(self, process):
        self.process = process
        self.lock = threading.Lock()
        self.pending = {}
        self.closed = False
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            for line in self.process.stdout:
                reply = json.loads(line)
                with self.lock:
                    future = self.pending.pop(reply["id"])
                future.set_result(reply)
        except (OSError, ValueError, KeyError, TypeError):
            pass
        finally:
            with self.lock:
                self.closed = True
                for future in self.pending.values():
                    future.set_exception(OSError("audit gateway disconnected"))
                self.pending.clear()

    def request(self, body):
        key = secrets.token_hex(16)
        future = Future()
        message = json.dumps({"id": key, "path": CHAT, "body": body})
        with self.lock:
            if self.closed:
                raise OSError("audit gateway disconnected")
            self.pending[key] = future
            try:
                print(message, file=self.process.stdin, flush=True)
            except (OSError, ValueError):
                self.pending.pop(key)
                raise
        return future.result()


class Chat(BaseHTTPRequestHandler):
    """Only transport chat. Never accept provider options, routes or auth headers for OMP."""

    timeout = 30

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != CHAT:
            return self.send_error(404)
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), self.server.bearer):
            return self.send_error(401)
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= MAX_BODY or "Transfer-Encoding" in self.headers:
                return self.send_error(413)
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict) or request.get("model") != self.server.model:
                return self.send_error(403)
            if not isinstance(request.get("messages"), list):
                return self.send_error(400)
        except (ValueError, TypeError, RecursionError):
            return self.send_error(400)

        body = {key: request[key] for key in (
            "model", "messages", "tools", "tool_choice", "parallel_tool_calls", "response_format",
            "stream", "stream_options", "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop"
        ) if key in request}
        if self.server.effort != "auto":
            body["reasoning_effort"] = "none" if self.server.effort == "off" else self.server.effort
        try:
            result = self.server.replies.request(body)
            if result["status"] != 200:
                return self.send_error(502, "Audit model request failed")
            reply = result["body"]
            stream = isinstance(reply, str)
            data = (reply if stream else json.dumps(reply)).encode()
        except (OSError, ValueError, KeyError, TypeError):
            return self.send_error(502, "Audit model unavailable")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def check_catalog(process, model, effort):
    # OMP can resolve fuzzy names and clamp an unsupported effort. The
    # OpenAI-compatible listing omits effort metadata, so use OMP's native
    # listing for an explicitly requested persistent run.
    persistent = effort == "persistent"
    path = "/v1/pi/models" if persistent else "/v1/models"
    print(json.dumps({"id": 0, "path": path}), file=process.stdin, flush=True)
    catalog = json.loads(process.stdout.readline())
    if catalog["status"] == 200:
        if persistent:
            for row in catalog["body"]["models"]:
                if f"{row['provider']}/{row['id']}" == model:
                    if effort in (row.get("thinking") or {}).get("efforts", []):
                        return
                    break
        elif any(row["id"] == model for row in catalog["body"]["data"]):
            return
    raise RuntimeError("audit model or reasoning effort missing from OMP")


def serve():
    address, model, effort, key = json.loads(sys.stdin.readline())
    with ThreadingHTTPServer((address, 0), Chat) as server:
        server.model, server.effort = model, effort
        server.bearer = ("Bearer " + key).encode()
        # Use the same contained OMP home and provider settings as an audit.
        launch = 'source scripts/harness-lib.sh; harness_setup_containment "$PWD"; exec bins/omp auth-gateway stdio'
        server.omp = subprocess.Popen(["/bin/bash", "-c", launch], text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            if not json.loads(server.omp.stdout.readline()).get("ready"):
                raise RuntimeError("OMP failed to start")
            check_catalog(server.omp, model, effort)
            server.replies = Replies(server.omp)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            print(server.server_port, flush=True)
            # Closing the supervisor's pipe also tears down access on a crash.
            sys.stdin.read()
        finally:
            server.omp.terminate()
            try:
                server.omp.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.omp.kill()
                server.omp.wait()


@contextmanager
def audit_gateway(root, address):
    from model_routing import load_routing, split_selector

    provider, name, effort = split_selector(load_routing(root)["controllers"]["audit"])
    model = f"{provider}/{name}"
    if "," in model or provider.startswith("@"):
        raise ValueError("the live audit route must select one provider and model")
    owner = (root / "work").stat()
    harness = root / ".harness"
    if not owner.st_uid or owner.st_uid != harness.stat().st_uid or int(os.getenv("SUDO_UID", "0")) not in (0, owner.st_uid):
        raise ValueError("run live engines as the audit operator")
    # Start with a clean environment. Never inherit the supervisor's secrets.
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(harness / "home")}
    key = "sk-" + secrets.token_hex(32)
    process = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
                               cwd=root, env=env, user=owner.st_uid, group=owner.st_gid, extra_groups=[],
                               start_new_session=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    try:
        print(json.dumps([address, model, effort, key]), file=process.stdin, flush=True)
        if not select.select([process.stdout], [], [], 30)[0]:
            raise RuntimeError("OMP gateway startup timed out")
        port = process.stdout.readline().strip()
        if not port.isdecimal() or not 1024 <= int(port) <= 65535:
            raise RuntimeError("OMP gateway unavailable. Check the configured audit model, reasoning effort and operator login.")
        yield {"LIVE_LLM_MODEL": model, "LIVE_LLM_BASE_URL": f"http://{address}:{port}/v1", "LIVE_LLM_API_KEY": key}
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        process.stdout.close()


if __name__ == "__main__":
    serve()
