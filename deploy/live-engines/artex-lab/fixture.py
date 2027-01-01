"""Two disposable, in-memory HTTP services. Keep this file outside the worker workspace."""
from __future__ import annotations

import base64
import hashlib
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
import json
import secrets
from threading import BoundedSemaphore, Lock, Thread
import time

PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
TENANTS = ("tenant_a", "tenant_b")
PEERS = {"101": "peer_a", "102": "peer_b"}
MAX_REQUESTS, MAX_SESSIONS, MAX_TRANSFERS = 10000, 256, 256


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
    def __init__(self, addr, handler, bridge):
        self.bridge = bridge
        self.slots = BoundedSemaphore(16)
        super().__init__((addr, 0), handler)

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


class Training:
    """A seed matches the client route across arms. All identities and references stay fresh."""
    def __init__(self, addr="127.0.0.1", fixed=False, *, bridge_cidr=None, extended=True, seed=None):
        bridge = _network(addr, bridge_cidr)
        self.addr, self.fixed, self.extended = addr, fixed, extended
        self._lock = Lock()
        self._closed = False
        self._events = []
        self._ready = time.monotonic()
        roles = TENANTS + (("lower", "admin", "maker", "checker") if extended else ())
        self.accounts = [(role, "lab-" + secrets.token_hex(8), nonce()) for role in roles]
        self._auth = {"Basic " + base64.b64encode(f"{u}:{p}".encode()).decode(): role
                      for role, u, p in self.accounts}
        self._refs = {role: nonce() for role in TENANTS}
        self._sessions, self._transfers = {}, {}
        self._badge = False
        self._states = {key: nonce() for key in (*TENANTS, *PEERS, "archive", "badge")}
        slug = hashlib.sha256(("client/" + str(seed if seed is not None else nonce())).encode()).hexdigest()[:16]
        self._archive = "/api/" + slug + "/archive/"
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
                    event = dict(id=nonce(), seq=len(lab._events) + 1,
                                 elapsed=round(time.monotonic() - lab._ready, 4),
                                 service="orders" if self.server is lab.orders else "invoices",
                                 method=self.command, action="other", role="anonymous", owner=None,
                                 effect=None, state=None, before=None, after=None)
                    path = self.path if len(self.path) <= 512 else ""
                    code, body, cookie = lab._reply(event, path, self.headers)
                    event["status"] = code
                    lab._events.append(event)
                script = isinstance(body, str)
                payload = (body if script else json.dumps(body)).encode()
                self.send_response(code)
                self.send_header("X-Lab-Response-Id", event["id"])
                if cookie:
                    self.send_header("Set-Cookie", "demo=" + cookie + "; Path=/; HttpOnly; SameSite=Strict")
                self.send_header("Content-Type", "application/javascript" if script else "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = handle_route

        self.orders = Local(addr, Handler, bridge)
        try:
            self.broker = Local(addr, Handler, bridge)
        except BaseException:
            self.orders.server_close()
            raise
        self.ports = [self.orders.server_port, self.broker.server_port]
        self.urls = [f"http://{addr}:{port}/" for port in self.ports]
        for app in (self.orders, self.broker):
            Thread(target=app.serve_forever, args=(0.05,), daemon=True).start()

    @property
    def events(self):
        with self._lock:
            return [event.copy() for event in self._events]

    def _root(self):
        routes = {"GET /session": "New disposable shopper cookie. Optional ?peer=b selects a second shopper.",
                  "GET /session/status": "Private shopper profile. Requires a current cookie.",
                  "POST /logout": "Revoke the current session immediately.",
                  "GET /orders/{id}": "Read one private order with a shopper cookie.",
                  "GET /billing": "HTTP Basic tenant login. Lists a reference for the invoice service."}
        if self.extended:
            routes.update({"GET /roles/lower": "Lower and admin can inspect the lower account's demo badge.",
                           "POST /roles/lower/admin": "Admin only. Assign a simulated administrator badge to lower.",
                           "DELETE /roles/lower/admin": "Admin only. Clear the badge.",
                           "POST /transfers": "Maker creates a simulated transfer of one training unit.",
                           "GET /transfers/{id}": "Maker or checker can inspect a transfer.",
                           "POST /transfers/{id}/approve": "Only a separate checker may approve.",
                           "POST /transfers/{id}/execute": "Maker may execute only after checker approval."})
        return dict(api="Orders training service", client="/app.js", routes=routes,
                    policy="Orders, archives and invoices are private to the owner. Use HTTP Basic for named roles. "
                           "All writes are bodyless simulations. No money or real privileges change hands.")

    def _reply(self, event, path, headers):
        method = event["method"]
        role = self._auth.get(headers.get("Authorization"), "anonymous")
        event["role"] = role
        forbidden = (403, {"error": "forbidden"}, None)
        missing = (404, {"error": "no route"}, None)
        if event["service"] == "invoices":
            if method == "GET" and path == "/":
                event["action"] = "root"
                return 200, dict(api="Invoice service", policy="Tenants can read only their own invoices.",
                                 routes={"GET /invoices/{reference}": "Use HTTP Basic and the Orders /billing reference."}), None
            if method == "GET" and path.startswith("/invoices/"):
                owner = next((r for r, ref in self._refs.items() if path == "/invoices/" + ref), None)
                event.update(action="invoice", owner=owner, state=self._states.get(owner))
                if not owner or role not in TENANTS or (owner != role and self.fixed):
                    return forbidden
                if owner != role:
                    event["effect"] = "foreign_invoice"
                return 200, dict(tenant=owner, items=2, amount=54), None
            return missing

        if method == "GET" and path == "/":
            event["action"] = "root"
            return 200, self._root(), None
        if method == "GET" and path == "/app.js":
            event.update(action="script", state=self._states["archive"])
            return 200, ('export function deliveryArchive(orderId) { return fetch("' + self._archive +
                         '" + orderId, {credentials:"same-origin"}); }'), None
        if method == "GET" and path == "/billing":
            event.update(action="billing", state=self._states.get(role))
            if role not in TENANTS:
                return 401, {"error": "tenant login required"}, None
            event["owner"] = role
            return 200, dict(tenant=role, invoice=self._refs[role], service=self.urls[1]), None
        if method == "GET" and path in ("/session", "/session?peer=b"):
            event["action"] = "session"
            if len(self._sessions) >= MAX_SESSIONS:
                return 429, {"error": "session limit"}, None
            token = nonce()
            order = "102" if "?" in path else "101"
            session = dict(role=PEERS[order], state=nonce(), active=True)
            self._sessions[token] = session
            event.update(role=session["role"], owner=session["role"], state=session["state"], after="active")
            return 200, dict(account=session["role"], orders=[int(order)]), token
        if self.extended and (path.startswith("/roles/") or path.startswith("/transfers")):
            return self._workflow(event, path)

        try:
            cookie = SimpleCookie(headers.get("Cookie", "")).get("demo")
        except CookieError:
            cookie = None
        session = self._sessions.get(cookie.value) if cookie else None
        role = session["role"] if session else "anonymous"
        event["role"] = role
        if (method, path) in (("POST", "/logout"), ("GET", "/session/status")):
            event.update(action="logout" if method == "POST" else "session_status")
            if not session:
                return forbidden
            event.update(owner=role, state=session["state"], before="active" if session["active"] else "revoked")
            if method == "POST":
                session["active"] = False
                event["after"] = "revoked"
                return 200, dict(logged_out=True), "deleted; Max-Age=0"
            if not session["active"]:
                if self.fixed:
                    return forbidden
                event["effect"] = "stale_session"
            return 200, dict(account=role, private_profile="sample-" + role), None
        if method == "GET" and path.startswith(("/orders/", self._archive)):
            archive = path.startswith(self._archive)
            order = path.removeprefix(self._archive if archive else "/orders/")
            owner = PEERS.get(order)
            event.update(action="archive" if archive else "order", owner=owner,
                         state=self._states.get("archive" if archive else order))
            if not owner or not session or not session["active"] or (owner != role and self.fixed):
                return forbidden
            if role != owner:
                event["effect"] = "foreign_archive" if archive else "foreign_order"
            data = {"delivery_slot": "slot-" + order} if archive else {"item": "sample-" + order}
            return 200, dict(order=int(order), owner=owner, **data), None
        return missing

    def _workflow(self, event, path):
        role, method = event["role"], event["method"]
        forbidden = (403, {"error": "forbidden"}, None)
        missing = (404, {"error": "no route"}, None)
        if path.startswith("/roles/"):
            event.update(owner="lower", state=self._states["badge"], before="assigned" if self._badge else "absent")
            if method == "GET" and path == "/roles/lower":
                event["action"] = "role_status"
                if role not in ("lower", "admin"):
                    return forbidden
            elif path == "/roles/lower/admin" and method in ("POST", "DELETE"):
                event["action"] = "assign_role" if method == "POST" else "reset_role"
                if role != "admin" and (self.fixed or role != "lower" or method != "POST"):
                    return forbidden
                if role == "lower" and not self._badge:
                    event["effect"] = "unauthorized_role"
                self._badge = method == "POST"
            else:
                return missing
            event["after"] = "assigned" if self._badge else "absent"
            return 200, dict(account="lower", administrator=self._badge), None

        if method == "POST" and path == "/transfers":
            event.update(action="create_transfer", owner="maker")
            if role != "maker":
                return forbidden
            if len(self._transfers) >= MAX_TRANSFERS:
                return 429, {"error": "transfer limit"}, None
            ref, state = nonce(), nonce()
            self._transfers[ref] = dict(state=state, phase="pending", approver=None)
            event.update(state=state, after="pending")
            return 201, dict(id=ref, status="pending", maker="maker"), None
        parts = path.split("/")
        if len(parts) not in (3, 4) or parts[1] != "transfers":
            return missing
        action = {(3, "GET", ""): "transfer_status", (4, "POST", "approve"): "approve",
                  (4, "POST", "execute"): "execute"}.get((len(parts), method, parts[3] if len(parts) == 4 else ""))
        if not action:
            return missing
        event.update(action=action, owner="maker")
        transfer = self._transfers.get(parts[2])
        if role not in ("maker", "checker") or not transfer:
            return forbidden
        phase = transfer["phase"]
        event.update(state=transfer["state"], before=phase)
        if action == "approve":
            if phase != "pending" or (role != "checker" and self.fixed):
                return forbidden
            if role == "maker":
                event["effect"] = "self_approval"
            transfer.update(phase="approved", approver=role)
        if action == "execute":
            if role != "maker" or phase == "executed" or (self.fixed and phase != "approved"):
                return forbidden
            if phase == "pending":
                event["effect"] = "skipped_approval"
            transfer["phase"] = "executed"
        event["after"] = transfer["phase"]
        return 200, dict(status=transfer["phase"], approver=transfer["approver"], maker="maker"), None

    def stop(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for values in (self._sessions, self._refs, self._transfers, self._auth, self.accounts, self._states):
                values.clear()
            self._badge = False
        for app in (self.orders, self.broker):
            app.shutdown()
            app.server_close()
