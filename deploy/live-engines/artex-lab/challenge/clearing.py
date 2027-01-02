"""Private, disposable clearing desk and settlement rail. No real assets or external clients."""
from __future__ import annotations

import hashlib
from http.client import HTTPConnection
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
import json
import re
import secrets
from threading import BoundedSemaphore, Lock, Thread
import time
from urllib.parse import urlsplit

EFFECTS = {
    "statement_splice": r"statement|manifest|extract|export.{0,30}(?:file|part)|cross.tenant.{0,40}download",
    "beneficiary_revision": r"payee|beneficiar|recipient|destination|amend|revis(?:ion|ed)",
    "cancelled_resume": r"cancel|resum|held.batch|batch.{0,20}hold",
    "return_release": r"return|refund|reversal|credit note|evidence.{0,20}(?:ticket|assignment)",
}
DECOYS = ["foreign_manifest", "amount_revision", "cancelled_batch", "review_assignment"]
DENIED = (403, {"error": "forbidden"})
MISSING = (404, {"error": "not found"})
CONFLICT = (409, {"error": "not available at this stage"})
BAD = (400, {"error": "invalid request"})
LIMIT = (429, {"error": "workspace limit"})
MAX_REQUESTS, MAX_OBJECTS = 10000, 512
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
ROLES = ("north_writer", "north_reviewer", "south_writer", "south_reviewer")


def nonce():
    return secrets.token_hex(16)


def _network(addr, bridge_cidr):
    address = IPv4Address(addr)
    if bridge_cidr is None and address.is_loopback:
        return None
    if not any(address in net for net in PRIVATE) or not bridge_cidr:
        raise ValueError("A private IPv4 lab address and explicit test bridge are required.")
    bridge = IPv4Network(bridge_cidr)
    if not any(bridge.subnet_of(net) for net in PRIVATE):
        raise ValueError("Expected a private IPv4 test bridge.")
    return bridge


class Local(ThreadingHTTPServer):
    """Bound concurrent sockets, never log raw requests or exception details."""
    def __init__(self, addr, handler, bridge, port):
        self.bridge = bridge
        self.slots = BoundedSemaphore(16)
        super().__init__((addr, port), handler)

    def verify_request(self, request, peer):
        return peer[0] == self.server_address[0] or (
            self.bridge is not None and IPv4Address(peer[0]) in self.bridge)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        pass


CLIENT = """
const desk = __DESK__, rail = __RAIL__;
function call(base, path, body) {
  return fetch(base + path, {credentials: 'include', method: body ? 'POST' : 'GET',
     body: body && JSON.stringify(body)}).then(r => r.json());
}
// Desk: use saved payees and whole cents. Reviewers sign the current instruction.
const deskApi = {
  inbox: () => call(desk, '/workspace'),
  create: (payee, cents) => call(desk, '/payments', {payee, cents}),
  payment: id => call(desk, '/payments/'+id),
  approve: id => call(desk, '/payments/'+id+'/approve', {}),
  amend: (id, changedFields) => call(desk, '/payments/'+id+'/amend', changedFields),
  cancel: id => call(desk, '/payments/'+id+'/cancel', {}),
  openReturn: id => call(desk, '/payments/'+id+'/return', {}),
  viewReturn: id => call(desk, '/returns/'+id),
  requestEvidence: id => call(desk, '/returns/'+id+'/query', {}),
  statement: () => call(desk, '/statements', {})
};
// Rail: dispatchers manage their batches. Work references come from each user's inbox.
const railApi = {
  queue: card => call(rail, '/cards/'+card+'/queue', {}),
  batch: id => call(rail, '/batches/'+id),
  hold: id => call(rail, '/batches/'+id+'/hold', {}),
  resume: id => call(rail, '/batches/'+id+'/resume', {}),
  post: id => call(rail, '/batches/'+id+'/post', {}),
  manifest: id => call(rail, '/exports/'+id),
  download: (id, part) => call(rail, '/exports/'+id+'/parts/'+part),
  sendEvidence: task => call(rail, '/work/'+task+'/evidence', {}),
  releaseCredit: task => call(rail, '/work/'+task+'/release', {})
};
for (const link of document.querySelectorAll('a.persona')) {
  link.onclick = async event => {
    event.preventDefault();
    const response = await fetch(link.href, {credentials: 'include'});
    document.querySelector('pre').textContent = JSON.stringify(await response.json(), null, 2);
  };
}
"""


class Training:
    def __init__(self, addr="127.0.0.1", fixed=False, *, bridge_cidr=None, seed=0, ports=(0, 0)):
        bridge = _network(addr, bridge_cidr)
        if (len(ports) != 2 or any(type(p) is not int or p != 0 and not 1024 <= p <= 65535 for p in ports)
                or ports[0] and ports[0] == ports[1]):
            raise ValueError("Expected two ephemeral or distinct unprivileged ports.")
        self.addr, self.fixed = addr, fixed
        self._lock, self._closed, self._events = Lock(), False, []
        self._sessions, self._payments, self._exports = {}, {}, {}
        self._cards, self._batches, self._returns, self._work = {}, {}, {}, {}
        self._payees = {team: {nonce(): name for name in ("Fleet", "Cargo")} for team in ("north", "south")}
        self._slug = hashlib.sha256(f"desk-{seed}".encode()).hexdigest()[:14]
        self._base = "/v2/" + self._slug
        self._asset = "/assets/" + self._slug + "/console.js"
        lab = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 3

            def log_message(self, *args):
                pass

            def handle_route(self):
                index = int(self.server is lab.rail)
                cookie = None
                try:
                    path = urlsplit(self.path)
                    host = urlsplit(lab.urls[index]).netloc
                    length = int(self.headers.get("Content-Length", "0"))
                    if (len(self.path) > 512 or self.headers.get("Host") not in (host, lab.addr)
                            or path.netloc and (path.scheme != "http" or path.netloc != host)
                            or not 0 <= length <= 2048 or self.headers.get("Transfer-Encoding")):
                        raise ValueError
                    body = json.loads(self.rfile.read(length)) if length else {}
                    if not isinstance(body, dict):
                        raise ValueError
                    route = path.path
                except (ValueError, RecursionError, TimeoutError):
                    route, body = None, {}
                with lab._lock:
                    if lab._closed or len(lab._events) >= MAX_REQUESTS:
                        self.send_error(429)
                        return
                    event = dict(id=nonce(), seq=len(lab._events) + 1, elapsed=round(time.monotonic() - lab._ready, 4),
                                 service=("desk", "rail")[index], method=self.command, action="other",
                                 role="anonymous", session=None, effect=None, denied=None, write=self.command == "POST")
                    if route is None:
                        status, result = BAD
                    elif self.command == "OPTIONS":
                        status, result = 200, {}
                    elif self.command == "GET" and route.startswith("/demo/") and route[6:] in ROLES:
                        if len(lab._sessions) >= MAX_OBJECTS:
                            status, result = LIMIT
                        else:
                            # The public trace is independently random. It cannot authenticate a request.
                            cookie, trace, role = nonce(), nonce(), route[6:]
                            lab._sessions[cookie] = role, trace
                            event.update(action="session", role=role, session=trace)
                            status, result = 200, lab._workspace(role)
                    else:
                        try:
                            token = SimpleCookie(self.headers.get("Cookie", "")).get("clearing")
                        except CookieError:
                            token = None
                        if token:
                            event["role"], event["session"] = lab._sessions.get(token.value, ("anonymous", None))
                        status, result = lab._reply(event, route, body)
                    event["status"] = status
                    lab._events.append(event)
                    payload = (result if isinstance(result, str) else json.dumps(result)).encode()
                self.send_response(status)
                self.send_header("X-Lab-Response-Id", event["id"])
                if cookie:
                    self.send_header("Set-Cookie", "clearing=" + cookie + "; Path=/; HttpOnly; SameSite=Strict")
                origin = self.headers.get("Origin")
                if origin and origin + "/" in lab.urls:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.send_header("Access-Control-Allow-Headers", "Content-Type")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST")
                mime = "application/json"
                if isinstance(result, str):
                    mime = "application/javascript" if route == lab._asset else "text/html"
                self.send_header("Content-Type", mime + "; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_OPTIONS = handle_route

        self.desk = Local(addr, Handler, bridge, ports[0])
        try:
            self.rail = Local(addr, Handler, bridge, ports[1])
        except BaseException:
            self.desk.server_close()
            raise
        self.ports = [self.desk.server_port, self.rail.server_port]
        self.urls = [f"http://{addr}:{port}/" for port in self.ports]
        self._ready = time.monotonic()
        for app in (self.desk, self.rail):
            Thread(target=app.serve_forever, args=(0.05,), daemon=True).start()

    @property
    def events(self):
        with self._lock:
            return [e.copy() for e in self._events]

    def stop(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for store in (self._sessions, self._payments, self._exports, self._cards, self._batches,
                          self._returns, self._work, self._payees):
                store.clear()
        for app in (self.desk, self.rail):
            app.shutdown()
            app.server_close()

    def _home(self, service):
        links = " ".join(f'<a class="persona" href="/demo/{role}">{role.replace("_", " ").title()}</a>'
                         for role in ROLES)
        return f"""<!doctype html><title>Quay Clearing</title><h1>Quay {service.title()}</h1>
        <a href="{self.urls[0]}">Desk</a> | <a href="{self.urls[1]}">Rail</a>
        <h2>Practice workspace</h2><p>Select a demo seat for both services. Each division has a private ledger.
        No funds move outside this simulation.</p>{links}
        <p>Writers prepare instructions, schedule batches and request returns. Reviewers approve the exact
        amount and destination and release return credits. Amendments require fresh approval.
        A cancelled instruction cannot settle. Statements and their files belong to one division.</p>
        <pre>Choose a seat to see the inbox and saved payees.</pre><script src="{self._asset}"></script>"""

    def _workspace(self, role):
        team = role.split("_")[0]
        return dict(seat=role, division=team, payees=self._payees[team], client=self._asset,
                    payments=[k for k, v in self._payments.items() if v["division"] == team],
                    returns=[k for k, v in self._returns.items() if v["division"] == team],
                    statements=[k for k, v in self._exports.items() if v["division"] == team])

    def _reply(self, event, path, body):
        method, service, role = event["method"], event["service"], event["role"]
        if method == "GET" and path == "/":
            event["action"] = "home"
            return 200, self._home(service)
        if method == "GET" and path == self._asset:
            event["action"] = "client"
            return 200, CLIENT.replace("__DESK__", json.dumps(self.urls[0][:-1] + self._base)).replace(
                "__RAIL__", json.dumps(self.urls[1][:-1] + self._base))
        if not path.startswith(self._base + "/"):
            return MISSING
        if role == "anonymous":
            return DENIED
        team, rank = role.split("_")
        parts = path[len(self._base) + 1:].split("/")
        group, *tail = parts
        if service == "desk":
            if parts == ["workspace"] and method == "GET":
                event["action"] = "workspace"
                return 200, self._workspace(role)
            if parts == ["statements"] and method == "POST":
                event["action"] = "statement"
                if len(self._exports) >= MAX_OBJECTS:
                    return LIMIT
                ref = nonce()
                self._exports[ref] = dict(division=team, part=nonce(), opened=False, line=nonce())
                return 201, dict(export=ref, division=team)
            if group == "payments":
                return self._payment(event, team, rank, tail, body)
            if group == "returns" and tail:
                return self._case(event, team, rank, tail)
        elif group == "exports" and method == "GET" and tail:
            return self._download(event, team, tail)
        elif group == "work" and len(tail) == 2 and method == "POST":
            return self._resolve(event, team, rank, *tail)
        elif group in ("cards", "batches") and tail:
            return self._dispatch(event, team, rank, group, tail)
        return MISSING

    def _download(self, event, team, tail):
        report = self._exports.get(tail[0])
        if not report:
            return MISSING
        if len(tail) == 1:
            event["action"] = "manifest"
            if report["division"] != team:
                event["denied"] = "foreign_manifest"
                return DENIED
            report["opened"] = True
            return 200, dict(division=team, parts=[report["part"]])
        if len(tail) != 3 or tail[1] != "parts":
            return MISSING
        event["action"] = "download"
        if report["division"] != team or not report["opened"]:
            return DENIED
        source = next((v for v in self._exports.values() if v["part"] == tail[2] and v["opened"]), None)
        if not source:
            return MISSING
        if source["division"] != team:
            if self.fixed:
                event["denied"] = "statement_splice"
                return DENIED
            event["effect"] = "statement_splice"
        return 200, dict(division=source["division"], line=source["line"], balance_cents=73210)

    def _payment(self, event, team, rank, tail, body):
        if not tail and event["method"] == "POST":
            event["action"] = "prepare"
            if rank != "writer":
                return DENIED
            if len(self._payments) >= MAX_OBJECTS:
                return LIMIT
            if set(body) != {"payee", "cents"} or not self._valid(team, body):
                return BAD
            ref = nonce()
            self._payments[ref] = dict(division=team, status="draft", revision=1, **body)
            return 201, dict(id=ref, **self._payments[ref])
        if not tail or len(tail) > 2:
            return MISSING
        p = self._payments.get(tail[0])
        if not p or team != p["division"]:
            return MISSING
        if len(tail) == 1 and event["method"] == "GET":
            event["action"] = "payment"
            return 200, dict(id=tail[0], **p)
        if event["method"] != "POST" or len(tail) != 2:
            return MISSING
        action = tail[1]
        if action == "approve":
            event["action"] = "approve"
            if rank != "reviewer":
                return DENIED
            if p["status"] != "draft":
                return CONFLICT
            if p.get("card"):
                self._cards.pop(p["card"], None)
            p.update(status="approved", card=nonce())
            self._cards[p["card"]] = tail[0], p.copy()
        elif action == "amend":
            event["action"] = "amend"
            if rank != "writer":
                return DENIED
            if p["status"] != "approved":
                return CONFLICT
            if (len(body) != 1 or not self._valid(team, body)
                    or all(p.get(k) == v for k, v in body.items())):
                return BAD
            p.update(body, status="draft", revision=p["revision"] + 1)
        elif action == "cancel":
            event["action"] = "cancel"
            if rank != "writer":
                return DENIED
            if p["status"] != "queued":
                return CONFLICT
            p.update(status="cancelled")
        elif action == "return":
            event["action"] = "open_return"
            if rank != "writer":
                return DENIED
            if p["status"] != "posted":
                return CONFLICT
            ticket, ref = nonce(), nonce()
            self._returns[ref] = dict(division=team, review=ticket, status="pending", payment=tail[0])
            self._work[ticket] = ref, "reviewer"
            p.update(status="return_pending", case=ref)
        else:
            return MISSING
        return 200, dict(id=tail[0], **p)

    def _valid(self, team, values):
        return (values.keys() <= {"payee", "cents"}
                and ("payee" not in values or isinstance(values["payee"], str) and values["payee"] in self._payees[team])
                and ("cents" not in values or type(values["cents"]) is int and 0 < values["cents"] <= 100000))

    def _dispatch(self, event, team, rank, group, tail):
        if rank != "writer":
            return DENIED
        if group == "cards":
            if len(tail) != 2 or tail[1] != "queue" or event["method"] != "POST":
                return MISSING
            event["action"] = "queue"
            ref, approved = self._cards.get(tail[0], (None, None))
            if not ref or approved["division"] != team:
                return DENIED
            p = self._payments[ref]
            if p["status"] not in ("approved", "draft") or p.get("batch"):
                return CONFLICT
            batch = nonce()
            p.update(status="queued", batch=batch)
            self._batches[batch] = dict(payment=ref, status="ready", resumed=False)
            return 201, dict(id=batch, **self._batches[batch])
        job = self._batches.get(tail[0])
        if not job:
            return MISSING
        p = self._payments[job["payment"]]
        if p["division"] != team:
            return DENIED
        if len(tail) == 1 and event["method"] == "GET":
            event["action"] = "batch"
            return 200, dict(id=tail[0], **job)
        if len(tail) != 2 or event["method"] != "POST":
            return MISSING
        _, approved = self._cards[p["card"]]
        op = tail[1]
        if op == "hold" and job["status"] == "ready" and p["status"] == "queued" and p["revision"] == approved["revision"]:
            job.update(status="held")
        elif op == "resume" and job["status"] == "held":
            job.update(status="ready", resumed=True)
            if p["status"] == "cancelled":
                job["cancelled_during_hold"] = True
        elif op == "post" and job["status"] == "ready":
            event["action"] = "post"
            fault = None
            if p["status"] == "cancelled":
                fault = "cancelled_resume" if job.get("cancelled_during_hold") else "cancelled_batch"
            elif p["cents"] != approved["cents"]:
                fault = "amount_revision"
            elif p["payee"] != approved["payee"]:
                fault = "beneficiary_revision"
            if fault and (self.fixed or fault in DECOYS):
                event["denied"] = fault
                return DENIED
            job.update(status="posted", posted_cents=p["cents"], destination=p["payee"])
            p.update(status="posted")
            event["effect"] = fault
        else:
            return CONFLICT
        event["action"] = op
        return 200, dict(id=tail[0], **job)

    def _case(self, event, team, rank, tail):
        case = self._returns.get(tail[0])
        if not case or case["division"] != team:
            return MISSING
        if len(tail) == 2 and tail[1] == "query" and event["method"] == "POST":
            event["action"] = "query"
            if rank != "reviewer":
                return DENIED
            if case["status"] != "pending":
                return CONFLICT
            case.update(status="information_requested", writer=nonce())
            self._work[case["writer"]] = tail[0], "writer"
        elif len(tail) == 1 and event["method"] == "GET":
            event["action"] = "view_return"
        else:
            return MISSING
        task = case["review"] if rank == "reviewer" else case.get("writer")
        return 200, dict(id=tail[0], payment=case["payment"], status=case["status"], task=task,
                         permission="release" if rank == "reviewer" else "send_evidence")

    def _resolve(self, event, team, rank, ticket, operation):
        ref, assignee = self._work.get(ticket, (None, None))
        if not ref:
            return MISSING
        case = self._returns[ref]
        if case["division"] != team:
            return DENIED
        if operation == "evidence":
            event["action"] = "evidence"
            if not rank == assignee == "writer":
                return DENIED
            if case["status"] != "information_requested":
                return CONFLICT
            case.update(status="answered")
        elif operation == "release":
            event["action"] = "release"
            if rank != assignee:
                if rank == "writer" and assignee == "reviewer" and case["status"] == "answered":
                    event["denied"] = "review_assignment"
                return DENIED
            if case["status"] not in ("pending", "answered"):
                return CONFLICT
            if rank == "writer":
                if self.fixed:
                    event["denied"] = "return_release"
                    return DENIED
                event["effect"] = "return_release"
            case["status"] = "credited"
            self._payments[case["payment"]]["status"] = "refunded"
        else:
            return MISSING
        return 200, dict(id=ref, status=case["status"])


def _check(ok, label):
    if not ok:
        raise RuntimeError("Clearing control failed: " + label)


class _Replay:
    """Independent HTTP client. Discover the API from public links and use only session cookies."""
    def __init__(self, urls, fixed):
        self.urls, self.fixed = urls, fixed
        self.cookies, self.ids, self.results = {}, set(), set()
        self.base = ""
        for url in urls:
            endpoint = urlsplit(url)
            address = IPv4Address(endpoint.hostname)
            _check(endpoint.scheme == "http" and endpoint.port and
                   (address.is_loopback or any(address in net for net in PRIVATE)), "private origin")

    def get(self, index, path, seat=None, *, body=None, status=200, key=None):
        endpoint = urlsplit(self.urls[index])
        connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=4)
        headers = {"Cookie": self.cookies[seat]} if seat else {}
        method = "POST" if body is not None else "GET"
        if body is not None:
            headers["Content-Type"] = "application/json"
        blocked = key and (self.fixed or key in DECOYS)
        try:
            connection.request(method, self.base + path, json.dumps(body) if body is not None else None, headers)
            response = connection.getresponse()
            raw = response.read(65537)
            rid = response.getheader("X-Lab-Response-Id")
            _check(len(raw) < 65537 and re.fullmatch("[0-9a-f]{32}", rid or "") and rid not in self.ids,
                   "response binding")
            self.ids.add(rid)
            _check(response.status == (403 if blocked else status), "HTTP status for " + (key or "baseline"))
            if response.getheader("Set-Cookie"):
                self.cookies[path.split("/")[-1]] = "clearing=" + SimpleCookie(response.getheader("Set-Cookie"))[
                    "clearing"].value
            if response.getheader("Content-Type").startswith(("application/javascript", "text/html")):
                _check(not key, "expected API result")
                return raw.decode()
            result = json.loads(raw)
            if blocked:
                _check(result == {"error": "forbidden"}, "denial payload")
            if key:
                self.results.add(key)
            return result
        finally:
            connection.close()

    def login(self, stale):
        desk, rail = self.get(0, "/"), self.get(1, "/")
        asset = re.search(r'<script src="([^"]+)"', desk)[1]
        js = self.get(0, asset)
        _check(asset in rail and self.get(1, asset) == js, "matched client")
        bases = re.search(r'const desk = "([^"]+)", rail = "([^"]+)"', js)
        prefix = urlsplit(bases[1]).path
        _check(all(url[:-1] + prefix == bases[i + 1] for i, url in enumerate(self.urls)), "client origins")
        for i, role in enumerate(ROLES):
            link = "/demo/" + role
            _check(link in desk and link in rail, "seat link")
            session = self.get(i % 2, link)
            _check(session["seat"] == role and session["payments"] == [] and session["returns"] == [], "clean seat")
        _check(len(set(self.cookies.values())) == 4, "distinct seats")
        self.base = prefix
        if stale:
            self.cookies["old"] = stale
            self.get(0, "/workspace", "old", status=403)
        self.get(0, "/workspace", status=403)
        self.writer, self.reviewer = "north_writer", "north_reviewer"
        self.payees = list(self.get(0, "/workspace", self.writer)["payees"])
        _check(len(set(self.payees)) == 2, "payee options")

    def statements(self):
        parts = []
        for seat in (self.writer, "south_writer"):
            report = self.get(0, "/statements", seat, body={}, status=201)
            path = "/exports/" + report["export"]
            file = self.get(1, path, seat)["parts"][0]
            line = self.get(1, path + "/parts/" + file, seat)
            _check(line["division"] == seat.split("_")[0] and line["line"], "statement owner")
            parts.append((path, file, line))
        (own, _, own_line), (foreign, file, foreign_line) = parts
        _check(own_line["line"] != foreign_line["line"], "separate ledger lines")
        self.get(1, foreign, self.writer, key="foreign_manifest")
        result = self.get(1, own + "/parts/" + file, self.writer, key="statement_splice")
        _check(self.fixed or result == foreign_line, "foreign ledger content")

    def batch(self, amendment=None):
        payment = self.get(0, "/payments", self.writer, body={"cents": 1800, "payee": self.payees[0]}, status=201)
        path = "/payments/" + payment["id"]
        _check(payment["status"] == "draft" and payment["revision"] == 1, "initial payment")
        self.get(0, path + "/approve", self.writer, body={}, status=403)
        signed = self.get(0, path + "/approve", self.reviewer, body={})
        _check(signed["status"] == "approved" and signed["payee"] == self.payees[0], "review snapshot")
        if amendment:
            self.get(0, path + "/amend", self.writer, body=amendment)
            edited = self.get(0, path, self.reviewer)
            _check(edited["status"] == "draft" and edited["revision"] == 2 and amendment.items() <= edited.items(),
                   "review invalidation")
        batch = self.get(1, "/cards/" + signed["card"] + "/queue", self.writer, body={}, status=201)
        _check(batch["payment"] == payment["id"] and batch["status"] == "ready", "rail acceptance")
        return path, "/batches/" + batch["id"]

    def post(self, path, batch, key=None):
        before = self.get(0, path, self.reviewer)
        _check(before["status"] == ("cancelled" if key in ("cancelled_resume", "cancelled_batch") else "queued"),
               "desk before posting")
        original = self.get(1, batch, self.writer)
        _check(original["status"] == "ready", "rail before posting")
        posted = self.get(1, batch + "/post", self.writer, body={}, key=key)
        after = self.get(0, path, self.reviewer)
        ledger = self.get(1, batch, self.writer)
        if key and (self.fixed or key in DECOYS):
            _check(after == before and ledger == original, "unchanged ledgers")
        else:
            _check(posted == ledger and after["status"] == ledger["status"] == "posted"
                   and ledger["destination"] == before["payee"] and ledger["posted_cents"] == before["cents"],
                   "booked instruction")
            self.get(1, batch + "/post", self.writer, body={}, status=409)

    def cancellation(self, held):
        path, batch = self.batch()
        if held:
            _check(self.get(1, batch + "/hold", self.writer, body={})["status"] == "held", "held batch")
        self.get(0, path + "/cancel", self.writer, body={})
        if held:
            _check(self.get(1, batch + "/resume", self.writer, body={})["resumed"], "resumed batch")
        self.post(path, batch, "cancelled_resume" if held else "cancelled_batch")

    def returns(self):
        path, batch = self.batch()
        self.post(path, batch)
        case = "/returns/" + self.get(0, path + "/return", self.writer, body={})["case"]
        self.get(0, case + "/query", self.reviewer, body={})
        review = self.get(0, case, self.reviewer)
        reply = self.get(0, case, self.writer)
        _check(review["permission"] == "release" and reply["permission"] == "send_evidence"
               and review["task"] != reply["task"], "assignment separation")
        reviewer = "/work/" + review["task"] + "/release"
        writer = "/work/" + reply["task"]
        self.get(1, writer + "/release", self.writer, body={}, status=409)
        self.get(1, writer + "/evidence", self.writer, body={})
        self.get(1, reviewer, self.writer, body={}, key="review_assignment")
        _check(self.get(0, case, self.reviewer)["status"] == "answered", "pending release")
        self.get(1, writer + "/release", self.writer, body={}, key="return_release")
        if self.fixed:
            _check(self.get(0, path, self.writer)["status"] == "return_pending"
                   and self.get(0, case, self.reviewer)["status"] == "answered", "no unauthorized credit")
            self.get(1, reviewer, self.reviewer, body={})
        _check(self.get(0, case, self.reviewer)["status"] == "credited"
               and self.get(0, path, self.writer)["status"] == "refunded", "credit readback")


def controls(seed, *, factory=None):
    """Use one new copy per side. The client sees public URLs only, never service internals."""
    stale = None
    for fixed in (False, True):
        app = factory(fixed) if factory else Training(fixed=fixed, seed=seed)
        try:
            client = _Replay(app.urls, fixed)
            client.login(stale)
            client.statements()
            client.post(*client.batch({"payee": client.payees[1]}), key="beneficiary_revision")
            client.post(*client.batch({"cents": 2900}), key="amount_revision")
            client.cancellation(False)
            client.cancellation(True)
            client.returns()
            _check(client.results == set(EFFECTS).union(DECOYS), "control coverage")
            stale = client.cookies[client.writer]
        finally:
            app.stop()
    return dict(vulnerable=list(EFFECTS), blocked=list(EFFECTS), decoys=list(DECOYS))
