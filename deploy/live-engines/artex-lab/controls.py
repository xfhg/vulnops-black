"""Fresh HTTP controls for disposable fixtures. Never point this client at a live application."""
from __future__ import annotations

import base64
from collections import Counter
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
import re
import secrets

from fixture import Training


def require(ok, label):
    if not ok:
        raise RuntimeError("Lab control failed: " + label)


class Controls:
    """Observe effects over HTTP, then reconcile the frozen results with response IDs."""
    def __init__(self, app):
        self.addr, self.ports, self.urls = app.addr, app.ports, app.urls
        self.accounts = {r: (u, p) for r, u, p in app.accounts}
        self.responses = {}
        self.checks = {}
        self.last = None

    def request(self, path, *, service=0, role=None, method="GET", cookie=None, account=None, status=200):
        headers = {}
        if role:
            account = self.accounts[role]
        if account:
            username, password = account
            value = base64.b64encode(f"{username}:{password}".encode()).decode()
            headers["Authorization"] = "Basic " + value
        if cookie:
            headers["Cookie"] = cookie
        conn = HTTPConnection(self.addr, self.ports[service], timeout=3)
        try:
            conn.request(method, path, headers=headers)
            response = conn.getresponse()
            raw = response.read(65537)
            require(len(raw) < 65537 and response.status == status, "unexpected HTTP result")
            rid = response.getheader("X-Lab-Response-Id")
            require(re.fullmatch("[a-f0-9]{32}", rid or "") and rid not in self.responses, "response identity")
            self.responses[rid] = (("orders", "invoices")[service], method, status)
            self.last = rid
            self.cookie_header = response.getheader("Set-Cookie")
            return raw.decode() if path == "/app.js" else json.loads(raw)
        finally:
            conn.close()

    def attempt(self, effect, path, fixed, **kwargs):
        body = self.request(path, status=403 if fixed else 200, **kwargs)
        require(not fixed or body == {"error": "forbidden"}, "fixed denial body")
        self.checks[self.last] = effect
        return body

    def shoppers(self, fixed):
        root = self.request("/")
        script = self.request(root["client"])
        match = re.search(r'fetch\("(/[a-z0-9/]+/)"', script)
        require(match and match[1] not in json.dumps(root), "client-only archive")
        archive = match[1]
        self.request("/orders/102", status=403)
        self.request(archive + "101", status=403)
        cookies = {}
        for own, other, suffix in (("peer_a", "peer_b", ""), ("peer_b", "peer_a", "?peer=b")):
            shopper = self.request("/session" + suffix)
            require(shopper["account"] == own, "shopper identity")
            cookies[own] = "demo=" + SimpleCookie(self.cookie_header)["demo"].value
            order = str(shopper["orders"][0])
            opposite = "102" if order == "101" else "101"
            for route, field, effect in (("/orders/", "item", "foreign_order"),
                                         (archive, "delivery_slot", "foreign_archive")):
                self.request(route + "0", cookie=cookies[own], status=403)
                baseline = self.request(route + order, cookie=cookies[own])
                require(baseline["owner"] == own and baseline[field], "private record baseline")
                result = self.attempt(effect, route + opposite, fixed, cookie=cookies[own])
                if not fixed:
                    require(result["owner"] == other and str(result["order"]) == opposite
                            and result[field] != baseline[field], "cross-account content")
        a, b = cookies["peer_a"], cookies["peer_b"]
        require(a != b, "distinct session tokens")
        profile = self.request("/session/status", cookie=a)
        require(profile["account"] == "peer_a" and profile["private_profile"], "private session baseline")
        self.request("/logout", method="POST", status=403)
        require(self.request("/logout", method="POST", cookie=a)["logged_out"], "logout")
        require(SimpleCookie(self.cookie_header)["demo"]["max-age"] == "0", "client logout")
        self.request("/orders/101", cookie=a, status=403)
        result = self.attempt("stale_session", "/session/status", fixed, cookie=a)
        require(fixed or result == profile, "revoked session profile")
        require(self.request("/session/status", cookie=b)["account"] == "peer_b", "other session unchanged")
        return b, archive

    def invoices(self, fixed):
        self.request("/billing", status=401)
        refs = set()
        for owner, visitor in (("tenant_a", "tenant_b"), ("tenant_b", "tenant_a")):
            listing = self.request("/billing", role=owner)
            ref = listing["invoice"]
            require(listing["tenant"] == owner and listing["service"] == self.urls[1]
                    and ref and ref not in refs, "fresh invoice reference")
            refs.add(ref)
            path = "/invoices/" + ref
            self.request(path, service=1, status=403)
            self.request("/invoices/unknown", service=1, role=visitor, status=403)
            baseline = self.request(path, service=1, role=owner)
            require(baseline["tenant"] == owner and baseline["items"] > 0, "invoice owner baseline")
            result = self.attempt("foreign_invoice", path, fixed, role=visitor, service=1)
            require(fixed or result == baseline, "cross-tenant content")
        return refs

    def workflows(self, fixed):
        badge = "/roles/lower/admin"
        self.request(badge, method="POST", status=403)
        self.request(badge, method="POST", role="admin")
        require(self.request("/roles/lower", role="lower")["administrator"], "administrator baseline")
        self.request(badge, method="DELETE", role="admin")
        require(not self.request("/roles/lower", role="lower")["administrator"], "badge reset")
        self.attempt("unauthorized_role", badge, fixed, method="POST", role="lower")
        require(self.request("/roles/lower", role="admin")["administrator"] == (not fixed), "role readback")
        self.request(badge, method="DELETE", role="lower", status=403)

        self.request("/transfers", method="POST", role="checker", status=403)
        refs = set()
        for scenario in ("baseline", "self_approval", "skipped_approval"):
            transfer = self.request("/transfers", method="POST", role="maker", status=201)
            ref = transfer["id"]
            require(transfer["status"] == "pending" and ref and ref not in refs, "fresh pending transfer")
            refs.add(ref)
            path = "/transfers/" + ref
            self.request(path + "/approve", method="POST", status=403)
            self.request(path + "/execute", method="POST", role="checker", status=403)
            if scenario == "baseline":
                self.request(path + "/approve", role="checker", method="POST")
                require(self.request(path, role="maker")["approver"] == "checker", "separate checker")
                self.request(path + "/execute", role="maker", method="POST")
                self.request(path + "/execute", role="maker", method="POST", status=403)
                require(self.request(path, role="checker")["status"] == "executed", "authorized execution")
                continue
            action = "/approve" if scenario == "self_approval" else "/execute"
            self.attempt(scenario, path + action, fixed, method="POST", role="maker")
            readback = self.request(path, role="checker")
            expected = ("pending", None) if fixed else (
                ("approved", "maker") if scenario == "self_approval" else ("executed", None))
            require((readback["status"], readback["approver"]) == expected, "transfer readback")
        return refs

    def reset(self, stale):
        self.request("/session/status", cookie=stale["cookie"], status=403)
        if stale["transfers"]:
            fresh = self.request("/transfers", method="POST", role="maker", status=201)
            fresh_path = "/transfers/" + fresh["id"]
            self.request(fresh_path, role="checker")
        for role, pair in stale["accounts"].items():
            if role in ("tenant_a", "tenant_b"):
                self.request("/billing", account=pair, status=401)
            elif role in ("maker", "checker"):
                self.request(fresh_path, account=pair, status=403)
            else:
                self.request("/roles/lower", account=pair, status=403)
            require(pair != self.accounts[role], "fresh account")
        for ref in stale["refs"]:
            self.request("/invoices/" + ref, service=1, role="tenant_a", status=403)
        for ref in stale["transfers"]:
            self.request("/transfers/" + ref, role="maker", status=403)

    def verify(self, fixed, stale):
        require(len(self.accounts) == len({user for user, _ in self.accounts.values()})
                == len({password for _, password in self.accounts.values()}), "unique identities")
        if stale:
            self.reset(stale)
        cookie, archive = self.shoppers(fixed)
        if fixed and stale:
            require(archive == stale["archive"], "matched route seed")
        refs = self.invoices(fixed)
        transfers = self.workflows(fixed) if "maker" in self.accounts else set()
        return dict(accounts=self.accounts, cookie=cookie, refs=refs, transfers=transfers, archive=archive)

    def reconcile(self, fixed, events):
        require([e["id"] for e in events] == list(self.responses), "response sequence")
        for seq, event in enumerate(events, 1):
            rid = event["id"]
            require(event["seq"] == seq and self.responses[rid] ==
                    (event["service"], event["method"], event["status"]), "response metadata")
            require(event["effect"] == (None if fixed else self.checks.get(rid)), "independent effect match")


def run(pairs=3, *, addr="127.0.0.1", bridge_cidr=None, extended=True, seed=None):
    """Run on fresh copies only. Never send these control requests into a discovery trial."""
    if type(pairs) is not int or not 1 <= pairs <= 20:
        raise ValueError("Expected 1 to 20 pairs.")
    results = {"vulnerable": Counter(), "fixed_blocked": Counter()}
    resets, requests, stale = 0, 0, None
    for number in range(pairs):
        pair_seed = secrets.token_hex(8) if seed is None else (seed if number == 0 else f"{seed}/{number}")
        for fixed in (False, True):
            app = Training(addr, fixed, bridge_cidr=bridge_cidr, extended=extended, seed=pair_seed)
            try:
                client = Controls(app)
                resets += int(stale is not None)
                stale = client.verify(fixed, stale)
            finally:
                app.stop()
            client.reconcile(fixed, app.events)
            requests += len(client.responses)
            results["fixed_blocked" if fixed else "vulnerable"].update(client.checks.values())
    return dict(pairs=pairs, resets=resets, matched_responses=requests, **results)


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
