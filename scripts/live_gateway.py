"""A single live run may use the audit operator's OMP Chat Completions route."""
from __future__ import annotations

from concurrent.futures import Future
from collections import defaultdict
from contextlib import contextmanager
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import subprocess
import sys
import threading

CHAT = "/v1/chat/completions"
MAX_BODY = 8 * 1024 * 1024
TRAFFIC_TOOL = "get_finding_traffic"


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous tool arguments")
    return obj


def _list_arguments(text):
    """ARTEX 0.7.1 checks len(json.RawMessage), so even "" selects binding detail."""
    try:
        args = json.loads(text, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    if (not isinstance(args, dict) or args.get("binding_id") != ""
            or not re.fullmatch(r"[1-9][0-9]{0,18}", str(args.get("finding_id", "")))
            or int(args["finding_id"]) > 2**63 - 1
            or args.keys() - {"binding_id", "finding_id", "side", "offset", "length"}
            or args.get("side", "") not in ("", "request", "response")
            or any(type(args.get(k, 0)) is not int or args.get(k, 0) < 0 for k in ("offset", "length"))):
        return None
    del args["binding_id"]
    return json.dumps(args, separators=(",", ":"))


def artex_traffic_lists(tools, reply):
    """Normalize only the empty optional ID on the pinned read-only tool.

    OMP has already buffered the stream. Never parse prompts, history or tool
    output. A malformed response must pass through without a partial rewrite.
    """
    try:
        functions = [t["function"] for t in tools if t.get("type") == "function"
                     and t["function"]["name"] == TRAFFIC_TOOL]
        if len(functions) != 1:
            return reply
        schema = functions[0]["parameters"]
        if schema["required"] != ["finding_id"] or schema["properties"]["binding_id"]["type"] != "string":
            return reply
        if not isinstance(reply, str):
            replacements = []
            for choice in reply["choices"]:
                for call in choice["message"].get("tool_calls") or []:
                    fn = call["function"]
                    if call["type"] == "function" and fn["name"] == TRAFFIC_TOOL:
                        replacement = _list_arguments(fn["arguments"])
                        if replacement:
                            replacements.append((fn, replacement))
            for fn, replacement in replacements:
                fn["arguments"] = replacement
            return reply
        if not reply.rstrip().endswith("data: [DONE]"):
            return reply
        lines, frames, calls = reply.splitlines(keepends=True), {}, defaultdict(list)
        for i, line in enumerate(lines):
            if not line.startswith("data:") or line[5:].strip() == "[DONE]":
                continue
            frame = frames[i] = json.loads(line[5:], object_pairs_hook=_unique)
            if frame.get("error"):
                return reply
            for choice in frame["choices"]:
                for call in choice["delta"].get("tool_calls") or []:
                    if (type(choice["index"]) is not int or type(call["index"]) is not int
                            or call.get("type", "function") != "function"):
                        return reply
                    calls[choice["index"], call["index"]].append((i, call.get("function", {})))
        changed = set()
        for parts in calls.values():
            if [f["name"] for _, f in parts if f.get("name")] != [TRAFFIC_TOOL]:
                continue
            fragments = [(i, f) for i, f in parts if f.get("arguments") != "" and "arguments" in f]
            replacement = _list_arguments("".join(f["arguments"] for _, f in fragments))
            if replacement:
                for i, fn in fragments:
                    fn["arguments"], replacement = replacement, ""
                    changed.add(i)
        for i in changed:
            newline = lines[i][len(lines[i].rstrip("\r\n")):]
            lines[i] = "data: " + json.dumps(frames[i], separators=(",", ":")) + newline
        return "".join(lines)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return reply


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
            if getattr(self.server, "artex", False):
                reply = artex_traffic_lists(body.get("tools", []), reply)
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
    address, model, effort, key, artex = json.loads(sys.stdin.readline())
    with ThreadingHTTPServer((address, 0), Chat) as server:
        server.model, server.effort = model, effort
        server.artex = artex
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
def audit_gateway(root, address, *, artex=False):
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
        print(json.dumps([address, model, effort, key, artex]), file=process.stdin, flush=True)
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
