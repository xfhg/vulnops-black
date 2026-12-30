"""Private account admission, ARTEX 0.7.1 readback and cleanup without a network."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from live_api import TaskMismatch
from live_artex_accounts import MAX_BYTES, MAX_SECONDS, ROLES, load_accounts
from live_contract import compile_scope


class Native:
    engine = "artex"

    def __init__(self, rows):
        self.rows = [dict(row, id=i, task_id=7, source="user", password="__masked__")
                     for i, row in enumerate(rows, start=1)]
        self.owner = {"id": 7, "name": "vulnops-lab-artex"}
        self.deleted = []
        self.keep = False

    def tasks(self):
        return [self.owner]

    def request(self, method, route):
        prefix = "/api/tasks/7/credentials"
        if method == "GET" and route == prefix:
            return self.rows.copy()
        if method == "DELETE" and route.startswith(prefix + "/"):
            cid = int(route.split("/")[-1])
            self.deleted.append(cid)
            if not self.keep:
                self.rows = [row for row in self.rows if row["id"] != cid]
            return {"ok": True}
        raise AssertionError("Unexpected credential request")


class AccountsTest(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.state = Path(state.name)
        self.path = self.state / "artex-accounts" / "lab.json"
        self.path.parent.mkdir(mode=0o700)
        scope = compile_scope({"application": "lab", "targets": [
            {"host": "app.example", "protocol": "tcp", "ports": [8443]}]}, resolver=lambda _: ["192.0.2.5"])
        url = "https://app.example:8443/orders"
        self.data = {"run": "lab", "scope": scope, "endpoints": [{"url": url}]}
        self.document = {"engine": "artex", "run": "lab", "scope_sha256": scope["sha256"],
                         "synthetic": True, "model_safe": True, "expires_at": int(time.time()) + 600,
                         "accounts": [
                             {"role": "peer_a", "url": url, "username": "lab-first@example.test",
                              "password": secrets.token_hex(12) + "/+%23!"},
                             {"role": "peer_b", "url": url, "username": "lab-second@example.test",
                              "password": secrets.token_hex(12) + "/+%22!"}]}
        self.write()

    def write(self, **updates):
        self.path.write_text(json.dumps(dict(self.document, **updates)))
        self.path.chmod(0o600)

    def load(self, **kwargs):
        return load_accounts(self.state, self.data, "artex", **kwargs)

    def test_explicit_run_grant_only(self):
        self.assertIsNone(load_accounts(self.state, self.data, "antifox"))
        self.assertIsNone(load_accounts(self.state, dict(self.data, run="other"), "artex"))
        with self.assertRaises(ValueError):
            load_accounts(self.state, dict(self.data, run="../lab"), "artex")
        self.path.unlink()
        self.assertIsNone(self.load())
        with self.assertRaisesRegex(ValueError, "Missing approved"):
            self.load(required=True)

    def test_bind_approval_engine_scope_time_and_bounded_input(self):
        for bad in ({"run": "other"}, {"scope_sha256": "0" * 64}, {"engine": "antifox"},
                    {"synthetic": 1}, {"model_safe": False}, {"expires_at": "never"},
                    {"expires_at": int(time.time()) + MAX_SECONDS + 100}, {"accounts": []},
                    {"accounts": self.document["accounts"] * 5}, {"notes": "not permitted"}):
            self.write(**bad)
            with self.assertRaises(ValueError):
                self.load()
        for raw in ('{"synthetic":false,' + json.dumps(self.document)[1:], "[" * 2000, "x" * (MAX_BYTES + 1)):
            self.path.write_text(raw)
            with self.assertRaises(ValueError):
                self.load()
        self.write()
        self.data["scope"]["application"] = "changed"
        with self.assertRaises(ValueError):
            self.load()

    def test_exact_urls_and_distinct_approved_roles_only(self):
        first, second = self.document["accounts"]
        for bad in ({"role": "owner"}, {"role": "peer_a"}, {"username": first["username"].upper()},
                    {"username": "admin"}, {"username": "Peer_A"}, {"username": "title"}, {"username": "ENGINE"},
                    {"url": first["url"] + "/unlisted"}, {"url": "https://foreign.example/"},
                    {"note": "inject"}, {"username": "x\ny"}, {"password": ""}, {"password": "x" * 129},
                    {"password": "__masked__not-a-secret"}, {"password": "bad\nlinebreak"}):
            self.write(accounts=[first, dict(second, **bad)])
            with self.assertRaises(ValueError) as caught:
                self.load()
            self.assertNotIn(first["username"], str(caught.exception))
            self.assertNotIn(first["password"], str(caught.exception))
        for url in ("https://app.example:443/orders", "https://other.example:8443/orders",
                    first["url"] + "?key=secret", "https://a:b@app.example:8443/orders"):
            self.data["endpoints"] = [{"url": url}]
            self.write(accounts=[dict(first, url=url)])
            with self.assertRaises(ValueError):
                self.load()

    def test_private_modes_ownership_and_no_links(self):
        self.path.chmod(0o640)
        with self.assertRaises(ValueError):
            self.load()
        self.path.chmod(0o600)
        self.path.parent.chmod(0o750)
        with self.assertRaises(ValueError):
            self.load()
        self.path.parent.chmod(0o700)
        with patch("live_artex_accounts.os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(ValueError):
                self.load()
        other = self.state / "another"
        os.link(self.path, other)
        with self.assertRaises(ValueError):
            self.load()
        self.path.unlink()
        self.path.symlink_to(other)
        with self.assertRaises(ValueError):
            self.load()
        self.path.unlink()
        self.path.parent.rename(self.state / "elsewhere")
        self.path.parent.symlink_to(self.state / "elsewhere")
        with self.assertRaises(ValueError):
            self.load()

    def test_native_shape_role_subset_and_no_input_mutation(self):
        original = json.dumps(self.data)
        first = self.document["accounts"][0]
        for role in ROLES:
            self.write(accounts=[dict(first, role=role)])
            grant = self.load()
            self.assertEqual(grant.roles, [role])
            self.assertEqual(grant.credentials(), [{"domain": "app.example:8443", "note": role,
                                                    "username": first["username"], "password": first["password"]}])
            grant.credentials()[0].clear()
            grant.verify(Native(grant.credentials()), "7")
        self.assertEqual(original, json.dumps(self.data))

    def test_additional_origins_require_explicit_scope_and_never_duplicate_roles(self):
        second = "https://192.0.2.5:8443/broker"
        first, other = self.document["accounts"]
        records = [dict(first, role="tenant_a", additional_urls=[second]),
                   dict(other, role="tenant_b", additional_urls=[second])]
        self.write(accounts=records)
        with self.assertRaises(ValueError):
            self.load()
        self.data["endpoints"].append({"url": second})
        # Scope the literal address separately. Sharing an IP does not authorize an origin.
        scope = compile_scope({"application": "lab", "targets": [
            {"host": "app.example", "protocol": "tcp", "ports": [8443]},
            {"cidr": "192.0.2.5/32", "protocol": "tcp", "ports": [8443]}]}, resolver=lambda _: ["192.0.2.5"])
        self.data["scope"] = scope
        self.document["scope_sha256"] = scope["sha256"]
        self.write(accounts=records)
        grant = self.load()
        self.assertEqual(grant.roles, ["tenant_a", "tenant_b"])
        for row, role in zip(grant.credentials(), ["tenant_a", "tenant_a", "tenant_b", "tenant_b"], strict=True):
            self.assertEqual(row["note"], role)
        self.assertEqual([row["domain"] for row in grant.credentials()], ["app.example:8443", "192.0.2.5:8443"] * 2)
        client = Native(grant.credentials())
        grant.verify(client, "7")
        grant.revoke(client, "7")
        self.assertEqual(client.rows, [])
        for bad in ([], [first["url"]], [second] * 4, [second, second], [second + "2"], second):
            self.write(accounts=[dict(first, additional_urls=bad)])
            with self.assertRaises(ValueError):
                self.load()

    def test_expiry_withdrawal_and_replacement_prevent_handoff(self):
        grant = self.load()
        self.assertEqual(grant.fingerprint, hashlib.sha256(self.path.read_bytes()).hexdigest())
        client = Native(grant.credentials())
        with patch("live_artex_accounts.time.time", return_value=grant.expires_at):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.load().credentials()
            with self.assertRaisesRegex(ValueError, "expired"):
                grant.verify(client, "7")
            grant.revoke(client, "7")
            self.assertEqual(client.rows, [])
        self.path.unlink()
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            grant.credentials()
        self.write(expires_at=grant.expires_at + 1)
        self.assertNotEqual(self.load().fingerprint, grant.fingerprint)
        with self.assertRaisesRegex(ValueError, "changed"):
            grant.check()
        with self.assertRaisesRegex(ValueError, "changed"):
            grant.remove()
        self.assertTrue(self.path.exists())

    def test_readback_requires_distinct_user_rows_masked_and_owned(self):
        grant = self.load()
        for change in ({"source": "agent"}, {"note": "peer_b"}, {"password": ""}, {"password": "raw"},
                       {"id": 2}, {"task_id": 8}, {"username": "unexpected"}):
            client = Native(grant.credentials())
            client.rows[0].update(change)
            with self.assertRaises(ValueError):
                grant.verify(client, "7")
        client = Native(grant.credentials()[:1])
        with self.assertRaisesRegex(ValueError, "missing synthetic roles peer_b"):
            grant.verify(client, "7")
        grant.revoke(client, "7")
        self.assertEqual(client.rows, [])

    def test_wrong_owner_never_mutated_and_unconfirmed_removal_fails(self):
        grant = self.load()
        client = Native(grant.credentials())
        client.owner["name"] = "vulnops-other-artex"
        with self.assertRaises(TaskMismatch):
            grant.revoke(client, "7")
        client.owner["name"] = "vulnops-lab-artex"
        client.rows[1]["task_id"] = 9
        with self.assertRaises(ValueError):
            grant.revoke(client, "7")
        self.assertEqual(client.deleted, [])
        client.rows[1]["task_id"] = 7
        client.keep = True
        with self.assertRaisesRegex(ValueError, "not confirmed"):
            grant.revoke(client, "7")
        self.assertTrue(self.path.exists())

    def test_delete_our_rows_only_then_scrub_and_remove_grant(self):
        grant = self.load()
        client = Native(grant.credentials())
        other = dict(client.rows[0], id=3, source="agent", username="unrelated")
        client.rows.append(other)
        grant.verify(client, "7")
        grant.revoke(client, "7")
        self.assertEqual(client.deleted, [1, 2])
        self.assertEqual(client.rows, [other])
        self.assertTrue(self.path.exists())
        first = self.document["accounts"][0]
        name, password = first["username"], first["password"]
        basic = base64.b64encode(f"{name}:{password}".encode()).decode()
        publication = {"artex_roles": grant.roles, "limitations": ["echo " + name.upper(), quote(password, safe="")],
                       "observations": [{name: password}, "Basic " + basic], "count": 2}
        safe = grant.redact(publication)
        self.assertEqual(safe["artex_roles"], ["peer_a", "peer_b"])
        self.assertEqual(safe["count"], 2)
        for value in (name, name.upper(), password, basic, quote(password, safe="")):
            self.assertNotIn(value, json.dumps(safe) + repr(grant))
        self.assertIn(password, json.dumps(publication))
        grant.remove()
        self.assertFalse(self.path.exists())

    def test_html_and_json_escapes_do_not_leak_the_grant(self):
        prefix = secrets.token_hex(12)
        self.document["accounts"][0]["password"] = prefix + "&demo<account>"
        self.path.write_text(json.dumps(self.document))
        redact = self.load().redact
        for suffix in ("&amp;demo&lt;account&gt;", r"\u0026demo\u003caccount\u003e"):
            self.assertEqual(redact(prefix + suffix), "<redacted>")


if __name__ == "__main__":
    unittest.main()
