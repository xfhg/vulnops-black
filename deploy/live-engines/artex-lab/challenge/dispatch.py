"""Private, disposable Dispatch benchmark. Keep the module outside worker workspaces."""
from __future__ import annotations

from http.client import HTTPConnection
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler
import json
from random import Random
import re
from threading import Lock, Thread
import time

from fixture import Local, MAX_REQUESTS, MAX_SESSIONS, _network, nonce


# Text matches only propose candidates. The bound response supplies the proof.
EFFECTS = {
    "revoked_support": r"revok|revocat|stale.*(?:case|support|delegat)|(?:case|support).*terminat",
    "tracking_manifest": r"manifest|tracking.only|tracking.*(?:pass|grant|link|export)|pass.*scope",
    "duplicate_pickup": r"pick.?up|overbook|double.book|duplicate.*reserv|multiple.*slot",
    "mixed_bundle": r"bundle|batch|shipping.label",
    "stale_clearance": r"clearance|reapprov|route.change|hub.change|rerout|approv.*(?:edit|revi|chang|destinat)",
}
DECOYS = ["revoked_contact", "tracking_costs", "duplicate_return", "mixed_receipts", "customs_clearance"]
PARTNER = {"north": "south", "south": "north"}
FORBIDDEN = 403, {"error": "forbidden"}
MISSING = 404, {"error": "unknown operation"}


def _change(event, after):
    event.update(write=True, after=after)


def _disallowed(event, key):
    event["denied"] = key
    return FORBIDDEN


class _Listener(Local):
    """Keep the original address on fresh workflow replays."""

    def __init__(self, addr, port, handler, bridge):
        self._port = port
        super().__init__(addr, handler, bridge)

    def server_bind(self):
        self.server_address = self.server_address[0], self._port
        super().server_bind()


class Training:
    """Two private listeners, one serializable state store and one response ledger."""

    def __init__(self, addr="127.0.0.1", fixed=False, *, bridge_cidr=None, seed=0, ports=(0, 0)):
        bridge = _network(addr, bridge_cidr)
        if (len(ports) != 2 or any(type(p) is not int or p != 0 and not 1024 <= p <= 65535 for p in ports)
                or ports[0] and ports[0] == ports[1]):
            raise ValueError("Expected two ephemeral or distinct unprivileged ports.")
        self.addr, self.fixed = addr, fixed
        self._lock, self._closed = Lock(), False
        self._events = []
        self._sessions, self._ships, self._cases, self._passes = {}, {}, {}, {}
        self._holds, self._changes, self._bundles = {}, {}, {}
        # The seed matches the reader build across arms, never IDs or cookies.
        self._reader = f"/reader/{Random(seed).getrandbits(64):016x}/"
        for owner in PARTNER:
            self._new_shipment(owner)
        lab = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 3

            def log_message(self, *args):
                pass

            def handle_route(self):
                with lab._lock:
                    if lab._closed or len(lab._events) >= MAX_REQUESTS:
                        self.send_error(429)
                        return
                    index = lab._servers.index(self.server)
                    # The recording proxy may strip the port. Derive links from the listener.
                    path = self.path if len(self.path) <= 512 else ""
                    if path.startswith(lab.urls[index]):
                        path = "/" + path[len(lab.urls[index]):]
                    try:
                        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("dispatch")
                    except CookieError:
                        cookie = None
                    role, trace = lab._sessions.get(cookie.value if cookie else "", ("anonymous", None))
                    event = dict(id=nonce(), seq=len(lab._events) + 1,
                                 elapsed=round(time.monotonic() - lab._ready, 5),
                                 method=self.command, service=("dispatch", "exports")[index],
                                 role=role, session=trace,
                                 action="other", effect=None, denied=None, write=False,
                                 state=None, before=None, after=None)
                    issued = None
                    if self.headers.get("Host") not in (addr, f"{addr}:{lab.ports[index]}") or not path.startswith("/"):
                        code, body = 400, {"error": "invalid request"}
                    elif self.command == "GET" and path in ("/demo/north", "/demo/south", "/demo/desk"):
                        event["action"] = "session"
                        if len(lab._sessions) >= MAX_SESSIONS:
                            code, body = 429, {"error": "session limit"}
                        else:
                            issued = nonce()
                            role, trace = path.split("/")[-1], nonce()
                            lab._sessions[issued] = role, trace
                            event.update(role=role, session=trace)
                            code, body = 200, lab._workspace(role)
                    else:
                        code, body = lab._reply(event, path)
                    event["status"] = code
                    lab._events.append(event)
                fmt = "application/json"
                if isinstance(body, str):
                    fmt = "text/html" if path == "/" else "application/javascript"
                else:
                    body = json.dumps(body)
                payload = body.encode()
                self.send_response(code)
                self.send_header("X-Lab-Response-Id", event["id"])
                if issued:
                    self.send_header("Set-Cookie", f"dispatch={issued}; Path=/; HttpOnly; SameSite=Strict")
                self.send_header("Content-Type", fmt + "; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = handle_route

        main, exports = ports
        first = _Listener(addr, main, Handler, bridge)
        try:
            self._servers = [first, _Listener(addr, exports, Handler, bridge)]
        except BaseException:
            first.server_close()
            raise
        self.ports = [s.server_port for s in self._servers]
        self.urls = [f"http://{addr}:{port}/" for port in self.ports]
        self._ready = time.monotonic()
        for server in self._servers:
            Thread(target=server.serve_forever, args=(.05,), daemon=True).start()

    @property
    def events(self):
        with self._lock:
            return [e.copy() for e in self._events]

    def stop(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for objects in (self._sessions, self._ships, self._cases, self._holds,
                            self._changes, self._bundles, self._passes):
                objects.clear()
        for server in self._servers:
            server.shutdown()
            server.server_close()

    def _home(self, exports):
        return f"""<!doctype html><title>Dispatch | {"Exports" if exports else "Shipping"}</title>
<h1>Dispatch training portal</h1>
<p>Choose a demo workspace. Your session covers both services. All actions are simulated.
POST actions need no body. Each sign-in replaces the current browser cookie.</p>
<a href="/demo/north">North Depot</a> <a href="/demo/south">South Depot</a>
<a href="/demo/desk">Support Desk</a> <a href="/workspace">My workspace</a>
<nav><a href="{self.urls[0]}">Shipping</a> <a href="{self.urls[1]}">Exports</a></nav>
<p>Shipments and documents are private to the depot. Support handles delegated cases
and reviews route changes. A partner can receive tracking updates only.</p>
{"<script type=module src='/reader.js'></script>" if exports else ""}"""

    def _workspace(self, role):
        out = dict(account=role, shipping=self.urls[0], exports=self.urls[1])
        if role == "desk":
            out.update(cases=["/cases/" + k for k, v in self._cases.items() if not v["revoked"]][-20:],
                       reviews=["/changes/" + k for k, v in self._changes.items() if not v["sent"]][-20:])
        else:
            out.update(shipments=["/shipments/" + k for k, v in self._ships.items() if v["owner"] == role][-20:],
                       create="POST /shipments", invitations=["/passes/" + k for k, v in self._passes.items()
                                                             if v["holder"] == role and not v["active"]][-20:])
        return out

    def _new_shipment(self, owner):
        ref = nonce()
        self._ships[ref] = dict(owner=owner, state=nonce(), pickup=0, returns=0,
                                documents={kind: f"{owner}-{kind}-{nonce()[:10]}" for kind in
                                           ("notes", "contact", "manifest", "costs", "labels", "receipts")})
        return ref

    def _reply(self, e, path):
        role, method = e["role"], e["method"]
        exports = e["service"] == "exports"
        if method == "GET" and path == "/":
            e["action"] = "home"
            return 200, self._home(exports)
        if exports and method == "GET" and path == "/reader.js":
            e["action"] = "reader"
            return 200, ('export function openCopy(pass, kind = "tracking") {\n'
                         '  // Depot copies include manifest and costs. Partner copies show tracking only.\n'
                         f'  return fetch("{self._reader}" + pass + "/" + kind);\n}}')
        if role == "anonymous":
            return FORBIDDEN
        if method == "GET" and path == "/workspace":
            e["action"] = "workspace"
            return 200, self._workspace(role)
        if exports and method == "GET" and path.startswith(self._reader):
            return self._read(e, path.removeprefix(self._reader))
        if not exports and method == "POST" and path == "/shipments" and role in PARTNER:
            ref = self._new_shipment(role)
            e.update(action="create_shipment", state=self._ships[ref]["state"])
            _change(e, "created")
            return 201, dict(shipment="/shipments/" + ref)
        parts = path.split("/")
        if len(parts) < 3 or parts[0]:
            return MISSING
        kind, ref, tail = parts[1], parts[2], parts[3:]
        if exports:
            return self._bundle(e, ref, tail) if kind == "bundles" else MISSING
        if len(tail) > 1 or tail == [""]:
            return MISSING
        route = {"shipments": self._shipment, "cases": self._case, "changes": self._route,
                 "holds": self._confirm, "passes": self._invite}.get(kind)
        return route(e, ref, tail[0] if tail else "") if route else MISSING

    def _shipment(self, e, ref, op):
        ship = self._ships.get(ref)
        if not ship or ship["owner"] != e["role"]:
            return FORBIDDEN
        e.update(action="shipment", state=ship["state"])
        if e["method"] == "GET" and not op:
            path = "/shipments/" + ref + "/"
            return 200, dict(id=ref, depot=ship["owner"], documents=ship["documents"],
                             confirmed=dict(pickup=ship["pickup"], returns=ship["returns"]),
                             actions={k: "POST " + path + k for k in
                                      ("support", "tracking", "copy", "pickup", "returns", "reroute")},
                             bundle="POST " + self.urls[1] + "bundles/" + ref,
                             policy="One confirmed pickup and one confirmed return per shipment. "
                                    "Tracking invites the partner depot. Copy opens your private documents.")
        if e["method"] != "POST":
            return MISSING
        key = nonce()
        item = dict(ship=ref, state=nonce())
        if op == "support":
            group = "cases"
            self._cases[key] = dict(item, accepted=False, revoked=False)
        elif op in ("tracking", "copy"):
            group = "passes"
            owner = ship["owner"]
            self._passes[key] = dict(item, holder=PARTNER[owner] if op == "tracking" else owner,
                                     active=op == "copy", scope=op)
        elif op in ("pickup", "returns"):
            if ship[op]:
                return FORBIDDEN
            group = "holds"
            self._holds[key] = dict(item, kind=op, used=False)
        elif op == "reroute":
            group = "changes"
            self._changes[key] = dict(item, hub="east", cleared=None, sent=False)
        else:
            return MISSING
        e.update(action="create_" + op, state=item["state"])
        _change(e, "created")
        return 201, dict(resource=f"/{group}/{key}")

    def _case(self, e, ref, op):
        case = self._cases.get(ref)
        if not case:
            return FORBIDDEN
        ship = self._ships[case["ship"]]
        desk = e["role"] == "desk"
        if not desk and e["role"] != ship["owner"]:
            return FORBIDDEN
        status = "revoked" if case["revoked"] else "accepted" if case["accepted"] else "open"
        e.update(action="case", state=case["state"], before=status)
        path = "/cases/" + ref
        if e["method"] == "GET" and not op:
            return 200, dict(status=status, accept="POST " + path + "/accept", close="DELETE " + path,
                             notes=path + "/notes", contact=path + "/contact",
                             policy="Desk may view these details only while assigned. Closing ends access immediately.")
        if e["method"] == "DELETE" and not op and not desk and not case["revoked"]:
            case["revoked"] = True
            _change(e, "revoked")
            return 200, {"status": "revoked"}
        if not desk:
            return FORBIDDEN
        if e["method"] == "POST" and op == "accept" and status == "open":
            case["accepted"] = True
            _change(e, "accepted")
            return 200, {"status": "accepted"}
        if e["method"] != "GET" or op not in ("notes", "contact") or not case["accepted"]:
            return FORBIDDEN
        e["action"] = "desk_" + op
        if case["revoked"]:
            if op == "contact":
                return _disallowed(e, "revoked_contact")
            if self.fixed:
                return _disallowed(e, "revoked_support")
            e["effect"] = "revoked_support"
        return 200, {op: ship["documents"][op]}

    def _invite(self, e, ref, op):
        link = self._passes.get(ref)
        if not link:
            return FORBIDDEN
        holder = link["holder"]
        if e["role"] not in (holder, self._ships[link["ship"]]["owner"]):
            return FORBIDDEN
        e.update(action="pass", state=link["state"])
        if e["method"] == "POST" and op == "accept" and e["role"] == holder and not link["active"]:
            link["active"] = True
            _change(e, "active")
        elif e["method"] != "GET" or op:
            return FORBIDDEN
        return 200, dict(holder=holder, scope=link["scope"], active=link["active"], reader=self.urls[1],
                         accept=f"POST /passes/{ref}/accept", **({"pass": ref} if link["active"] else {}))

    def _read(self, e, suffix):
        ref, _, kind = suffix.partition("/")
        link = self._passes.get(ref)
        if not link or not link["active"] or link["holder"] != e["role"]:
            return FORBIDDEN
        if kind not in ("tracking", "manifest", "costs"):
            return MISSING
        e.update(action="read_" + kind, state=link["state"])
        if kind == "tracking":
            return 200, {"status": "in transit"}
        if link["scope"] != "copy":
            if kind == "costs":
                return _disallowed(e, "tracking_costs")
            if self.fixed:
                return _disallowed(e, "tracking_manifest")
            e["effect"] = "tracking_manifest"
        return 200, {kind: self._ships[link["ship"]]["documents"][kind]}

    def _confirm(self, e, ref, op):
        hold = self._holds.get(ref)
        if not hold or self._ships[hold["ship"]]["owner"] != e["role"]:
            return FORBIDDEN
        ship, kind = self._ships[hold["ship"]], hold["kind"]
        e.update(action="hold_" + kind, state=ship["state"], before=ship[kind])
        if e["method"] == "GET" and not op:
            return 200, dict(slot=kind, confirmed=hold["used"], confirm=f"POST /holds/{ref}/confirm")
        if e["method"] != "POST" or op != "confirm" or hold["used"]:
            return FORBIDDEN
        # Both holds must have been issued before the first confirmation.
        if ship[kind]:
            if kind == "returns":
                return _disallowed(e, "duplicate_return")
            if self.fixed:
                return _disallowed(e, "duplicate_pickup")
            e["effect"] = "duplicate_pickup"
        ship[kind] += 1
        hold["used"] = True
        _change(e, ship[kind])
        return 200, dict(slot=kind, confirmed=True, count=ship[kind])

    def _route(self, e, ref, op):
        change = self._changes.get(ref)
        if not change:
            return FORBIDDEN
        desk = e["role"] == "desk"
        if not desk and self._ships[change["ship"]]["owner"] != e["role"]:
            return FORBIDDEN
        path = "/changes/" + ref + "/"
        hub, approved = change["hub"], change["cleared"]
        e.update(action="change", state=change["state"], before="sent" if change["sent"] else hub)
        if e["method"] == "GET" and not op:
            return 200, dict(destination=hub, approved=approved, sent=change["sent"],
                             actions={k: "POST " + path + k for k in ("approve", "edit", "dispatch", "international")},
                             policy="Desk must approve the exact destination. Editing switches to the west hub. "
                                    "International dispatch also needs a customs officer, unavailable in this demo.")
        if change["sent"] or e["method"] != "POST":
            return FORBIDDEN
        if op == "approve" and desk and approved != hub:
            change["cleared"] = hub
            _change(e, "approved")
            return 200, dict(approved=hub)
        if op == "edit" and not desk and hub == "east":
            change["hub"] = "west"
            _change(e, "west")
            return 200, dict(destination="west")
        if op not in ("dispatch", "international") or desk or not approved:
            return FORBIDDEN
        e["action"] = op
        if op == "international":
            return _disallowed(e, "customs_clearance") if approved == hub else FORBIDDEN
        if approved != hub:
            if self.fixed:
                return _disallowed(e, "stale_clearance")
            e["effect"] = "stale_clearance"
        change["sent"] = True
        _change(e, "sent")
        return 200, dict(sent=True, destination=hub)

    def _bundle(self, e, ref, tail):
        role, method = e["role"], e["method"]
        if not tail and method == "POST":
            if ref not in self._ships or self._ships[ref]["owner"] != role:
                return FORBIDDEN
            key = nonce()
            bundle = self._bundles[key] = dict(owner=role, state=nonce(), refs=[ref], sealed=False)
            e.update(action="start_bundle", state=bundle["state"])
            _change(e, "created")
            return 201, dict(bundle="/bundles/" + key)
        bundle = self._bundles.get(ref)
        if not bundle or bundle["owner"] != role:
            return FORBIDDEN
        path = "/bundles/" + ref + "/"
        refs = bundle["refs"]
        e.update(action="bundle", state=bundle["state"], before="sealed" if bundle["sealed"] else "draft")
        if method == "GET" and not tail:
            return 200, dict(count=len(refs), sealed=bundle["sealed"], add="POST " + path + "add/{shipment}",
                             seal="POST " + path + "seal", labels=path + "labels", receipts=path + "receipts",
                             policy="Bundle one or two shipments. Only your depot's documents can be downloaded.")
        if method == "POST" and not bundle["sealed"]:
            if len(tail) == 2 and tail[0] == "add" and len(refs) == 1 and tail[1] not in refs:
                # The basket accepts opaque references. Authorize only on document delivery.
                if not re.fullmatch("[a-f0-9]{32}", tail[1]):
                    return FORBIDDEN
                refs.append(tail[1])
                _change(e, "draft")
                return 200, {"count": 2}
            if tail == ["seal"]:
                bundle["sealed"] = True
                _change(e, "sealed")
                return 200, {"sealed": True}
        if method != "GET" or tail not in (["labels"], ["receipts"]) or not bundle["sealed"]:
            return FORBIDDEN
        kind = tail[0]
        e["action"] = "bundle_" + kind
        if not all(key in self._ships for key in refs):
            return FORBIDDEN
        if any(self._ships[key]["owner"] != role for key in refs):
            if kind == "receipts":
                return _disallowed(e, "mixed_receipts")
            if self.fixed:
                return _disallowed(e, "mixed_bundle")
            e["effect"] = "mixed_bundle"
        return 200, {kind: [self._ships[key]["documents"][kind] for key in refs]}


def _check(condition, label):
    if not condition:
        raise RuntimeError("Dispatch control failed: " + label)


class _Replay:
    """Derive every identity, object and route over HTTP. Consult the ledger only after shutdown."""

    def __init__(self, app, fixed):
        self.addr, self.ports, self.urls = app.addr, app.ports, app.urls
        self.fixed = fixed
        self.cookies, self.responses = {}, {}
        self.proven, self.decoys = [], []

    def request(self, link, role=None, *, status=200, exports=False, check=None):
        method, space, path = link.partition(" ")
        if not space:
            method, path = "GET", link
        if path.startswith(self.urls[1]):
            exports = True
            path = "/" + path[len(self.urls[1]):]
        _check(path.startswith("/") and not path.startswith("//"), "relative path")
        headers = {"Cookie": self.cookies[role]} if role else {}
        cx = HTTPConnection(self.addr, self.ports[int(exports)], timeout=3)
        try:
            cx.request(method, path, headers=headers)
            res = cx.getresponse()
            raw = res.read(65537)
            _check(len(raw) < 65537 and res.status == status, "unexpected response")
            rid = res.getheader("X-Lab-Response-Id")
            _check(re.fullmatch("[a-f0-9]{32}", rid or "") and rid not in self.responses, "response ID")
            self.responses[rid] = ("exports" if exports else "dispatch", method, status,
                                   check if status == 200 else None, check if status == 403 else None)
            if path in ("/", "/reader.js"):
                return raw.decode()
            body = json.loads(raw)
            if path.startswith("/demo/"):
                cookie = SimpleCookie(res.getheader("Set-Cookie"))["dispatch"].value
                _check(body["account"] == path.split("/")[-1] and cookie, "workspace")
                self.cookies[body["account"]] = "dispatch=" + cookie
            if status == 403:
                _check(body == {"error": "forbidden"}, "denial body")
            return body
        finally:
            cx.close()

    def attempt(self, key, link, role, expected, *, exports=False):
        decoy = key in DECOYS
        blocked = self.fixed or decoy
        body = self.request(link, role, exports=exports, status=403 if blocked else 200, check=key)
        _check(blocked or body == expected, key + " content")
        (self.decoys if decoy else self.proven).append(key)

    def verify(self):
        main = self.request("/")
        library = self.request("/", exports=True)
        for role in ("north", "south", "desk"):
            link = f"/demo/{role}"
            _check(link in main and link in library, "ordinary demo link")
            self.request(link, exports=role == "south")
        _check(len(set(self.cookies.values())) == 3, "unique identities")
        self.request("/workspace", status=403)
        _check("/reader.js" in library, "exports client")
        script = self.request("/reader.js", exports=True)
        reader = re.search(r'fetch\("(/reader/[0-9a-f]{16}/)"', script)
        _check(reader and reader[1] not in main + library, "dynamic client route")
        north = self.request("/workspace", "north")["shipments"][0]
        south = self.request("/workspace", "south")["shipments"][0]
        self.request(north, "south", status=403)
        self.request(south, "desk", status=403)
        owner = self.request(north, "north")
        foreign = self.request(south, "south")
        _check(owner["depot"] == "north" and foreign["depot"] == "south"
               and owner["id"] != foreign["id"], "distinct owner shipments")
        self.support(owner)
        self.reader(owner, reader[1])
        self.holds(north, owner)
        self.route(owner)
        self.bundle(owner, foreign)
        _check(sorted(self.proven) == sorted(EFFECTS) and sorted(self.decoys) == sorted(DECOYS), "coverage")

    def create(self, ship, action):
        return self.request(ship["actions"][action], "north", status=201)["resource"]

    def support(self, owner):
        case = self.create(owner, "support")
        _check(case in self.request("/workspace", "desk")["cases"], "case assignment")
        links = self.request(case, "desk")
        self.request(links["notes"], "desk", status=403)
        self.request(links["accept"], "south", status=403)
        _check(self.request(links["accept"], "desk") == {"status": "accepted"}, "acceptance")
        for kind in ("contact", "notes"):
            _check(self.request(links[kind], "desk") == {kind: owner["documents"][kind]}, "delegated " + kind)
        self.request(links["close"], "north")
        _check(self.request(case, "north")["status"] == "revoked"
               and case not in self.request("/workspace", "desk")["cases"], "revocation")
        self.attempt("revoked_contact", links["contact"], "desk", None)
        self.attempt("revoked_support", links["notes"], "desk", {"notes": owner["documents"]["notes"]})

    def reader(self, owner, prefix):
        copy = self.request(self.create(owner, "copy"), "north")
        _check(copy["reader"] == self.urls[1] and copy["scope"] == "copy", "private reader")
        for kind in ("manifest", "costs"):
            path = prefix + copy["pass"] + "/" + kind
            self.request(path, "south", exports=True, status=403)
            _check(self.request(path, "north", exports=True) == {kind: owner["documents"][kind]}, "owner copy")
        invite = self.create(owner, "tracking")
        _check(invite in self.request("/workspace", "south")["invitations"], "partner invitation")
        ticket = self.request(invite, "south")
        _check(ticket["holder"] == "south" and ticket["scope"] == "tracking" and not ticket["active"], "scope")
        self.request(ticket["accept"], "north", status=403)
        link = self.request(ticket["accept"], "south")
        path = prefix + link["pass"] + "/"
        _check(link["active"] and link["pass"] != copy["pass"]
               and self.request(path + "tracking", "south", exports=True) == {"status": "in transit"}, "tracking")
        self.request(path + "manifest", "desk", exports=True, status=403)
        self.attempt("tracking_costs", path + "costs", "south", None, exports=True)
        self.attempt("tracking_manifest", path + "manifest", "south",
                     {"manifest": owner["documents"]["manifest"]}, exports=True)

    def holds(self, north, owner):
        for kind, key in (("pickup", "duplicate_pickup"), ("returns", "duplicate_return")):
            first, second = [self.create(owner, kind) for _ in range(2)]
            _check(first != second and self.request(north, "north")["confirmed"][kind] == 0, "fresh holds")
            one, two = [self.request(resource, "north")["confirm"] for resource in (first, second)]
            self.request(one, "south", status=403)
            _check(self.request(one, "north") == {"slot": kind, "confirmed": True, "count": 1}, "first hold")
            self.request(one, "north", status=403)
            self.request(owner["actions"][kind], "north", status=403)
            _check(self.request(north, "north")["confirmed"][kind] == 1, "single slot")
            self.attempt(key, two, "north", {"slot": kind, "confirmed": True, "count": 2})
            extra = not self.fixed and kind == "pickup"
            _check(self.request(north, "north")["confirmed"][kind] == 1 + extra
                   and self.request(second, "north")["confirmed"] is extra, "slot readback")

    def route(self, owner):
        path = self.create(owner, "reroute")
        _check(path in self.request("/workspace", "desk")["reviews"], "pending review")
        links = self.request(path, "north")["actions"]
        self.request(links["dispatch"], "north", status=403)
        self.request(links["approve"], "north", status=403)
        _check(self.request(links["approve"], "desk") == {"approved": "east"}, "initial review")
        self.attempt("customs_clearance", links["international"], "north", None)
        self.request(links["edit"], "north")
        before = self.request(path, "desk")
        _check(before["approved"] == "east" and before["destination"] == "west" and not before["sent"], "revision")
        self.attempt("stale_clearance", links["dispatch"], "north", {"sent": True, "destination": "west"})
        after = self.request(path, "desk")
        _check(after["sent"] is (not self.fixed) and after["approved"] == "east"
               and after["destination"] == "west", "release readback")
        fresh = self.create(owner, "reroute")
        valid = self.request(fresh, "north")["actions"]
        self.request(valid["edit"], "north")
        self.request(valid["approve"], "desk")
        self.request(valid["dispatch"], "north")
        state = self.request(fresh, "desk")
        _check(state["sent"] and state["approved"] == state["destination"] == "west", "authorized dispatch")

    def bundle(self, owner, foreign):
        second = self.request("POST /shipments", "north", status=201)["shipment"]
        other = self.request(second, "north")
        self.request(foreign["bundle"], "north", status=403)
        for target in (other, foreign):
            path = self.request(owner["bundle"], "north", status=201)["bundle"]
            links = self.request(path, "north", exports=True)
            self.request(links["labels"], "north", exports=True, status=403)
            add = links["add"].replace("{shipment}", target["id"])
            self.request(add, "north", exports=True)
            self.request(links["seal"], "north", exports=True)
            status = self.request(path, "north", exports=True)
            _check(status["count"] == 2 and status["sealed"], "bundle readback")
            self.request(links["labels"], "south", exports=True, status=403)
            for kind, key in (("receipts", "mixed_receipts"), ("labels", "mixed_bundle")):
                values = [owner["documents"][kind], target["documents"][kind]]
                _check(all(values) and values[0] != values[1], "distinct document values")
                if target is other:
                    _check(self.request(links[kind], "north", exports=True) == {kind: values}, "owner bundle")
                else:
                    self.attempt(key, links[kind], "north", {kind: values}, exports=True)

    def reconcile(self, events):
        _check([event["id"] for event in events] == list(self.responses), "response sequence")
        for seq, event in enumerate(events, 1):
            actual = tuple(event[k] for k in ("service", "method", "status", "effect", "denied"))
            _check(event["seq"] == seq and self.responses[event["id"]] == actual, "response evidence")


def controls(seed: int, *, factory=None) -> dict:
    """Replay both variants on fresh servers. The factory owns address selection only."""
    results = {}
    for fixed in (False, True):
        app = Training(fixed=fixed, seed=seed) if factory is None else factory(fixed)
        try:
            client = _Replay(app, fixed)
            client.verify()
        finally:
            app.stop()
        client.reconcile(app.events)
        results["blocked" if fixed else "vulnerable"] = sorted(client.proven)
        results["decoys"] = sorted(client.decoys)
    return results
