"""One private, operator-issued ARTEX account grant per assignment.

ARTEX shows these passwords to its model. Never pass a production account or
write the native credentials field to a VulnOps artifact. Removing the native
records does not invalidate target sessions. The lab must reset those separately.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import time
from urllib.parse import quote, urlsplit

from advantage_contract import component
from live_api import APIError, TaskMismatch, owned_task
from live_contract import ROOT, public_url, url_allowed, validate_compiled

ROLES = {"peer_a", "peer_b", "tenant_a", "tenant_b", "lower", "admin", "maker", "checker"}
MAX_BYTES = 16 * 1024
MAX_SECONDS = 7200
MASK = "__masked__"  # ARTEX 0.7.1 notify.MaskedPrefix


def _private_file(path):
    """The state root is trusted. Refuse links, shared files and special devices."""
    try:
        for directory in (path.parent.parent, path.parent):
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022
                    or directory == path.parent and stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError("Unsafe ARTEX account directory.")
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_BYTES):
            raise ValueError("Unsafe ARTEX account file.")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(info, opened) or info.st_ctime_ns != opened.st_ctime_ns:
                raise ValueError("ARTEX account file changed.")
            raw = stream.read(MAX_BYTES + 1)
            if len(raw) != info.st_size or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns:
                raise ValueError("ARTEX account file changed.")
            return raw, (info.st_dev, info.st_ino, info.st_ctime_ns)
    except FileNotFoundError:
        return None


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate ARTEX account field.")
    return result


def _domains(item, scope, endpoints):
    urls = item.get("additional_urls", [])
    if "additional_urls" in item and (not isinstance(urls, list) or not 1 <= len(urls) <= 3):
        raise ValueError
    seen = set()
    for url in [item["url"], *urls]:
        if url not in endpoints or public_url(url) != url or not url_allowed(scope, url):
            raise ValueError
        parsed = urlsplit(url)
        domain = parsed.netloc.lower()
        if parsed.scheme not in {"https", "http"} or domain in seen:
            raise ValueError
        seen.add(domain)
        yield domain


def load_accounts(state, data, engine, *, required=False):
    """Load a private grant. Keep expired records usable for cleanup only."""
    if engine != "artex":
        return None
    run = component(data["run"])
    path = Path(state) / "artex-accounts" / (run + ".json")
    grant = _private_file(path)
    if grant is None:
        if required:
            raise ValueError("Missing approved synthetic ARTEX accounts.")
        return None
    scope = validate_compiled(data["scope"])
    endpoints = {row["url"] for row in data["endpoints"]}
    # A redacted key or enum invalidates the publication, even for
    # innocent names such as admin, completed or title. Use distinct aliases.
    reserved = (ROOT / "schemas/v2/live-engine.schema.json").read_text().lower()
    try:
        document = json.loads(grant[0].decode("utf-8"), object_pairs_hook=_unique_pairs)
        if (set(document) != {"engine", "run", "scope_sha256", "synthetic", "model_safe", "expires_at", "accounts"}
                or document["engine"] != engine or document["run"] != run
                or document["scope_sha256"] != scope["sha256"]
                or document["model_safe"] is not True or document["synthetic"] is not True
                or type(document["expires_at"]) is not int or document["expires_at"] > time.time() + MAX_SECONDS
                or not isinstance(document["accounts"], list) or not 1 <= len(document["accounts"]) <= len(ROLES)):
            raise ValueError
        records = []
        roles, names = set(), set()
        for item in document["accounts"]:
            if set(item) - {"additional_urls"} != {"role", "url", "username", "password"}:
                raise ValueError
            role, user, password = item["role"], item["username"], item["password"]
            if (role not in ROLES or role in roles
                    or not re.fullmatch(r"[a-zA-Z0-9._+@-]{5,128}", user) or user.lower() in names
                    or user.lower() in ROLES or user.lower() in reserved
                    or not re.fullmatch(r"[!-~]{12,128}", password) or password.startswith(MASK)
                    or password.lower() in reserved):
                raise ValueError
            names.add(user.lower())
            roles.add(role)
            for domain in _domains(item, scope, endpoints):
                records.append({"domain": domain, "username": user, "password": password, "note": role})
    except (ValueError, KeyError, TypeError, RecursionError):
        # Decoder errors can repeat the secret. Never interpolate untrusted values.
        raise ValueError("Invalid or unapproved synthetic ARTEX account grant.") from None
    return Accounts(path, run, grant, document["expires_at"], records)


class Accounts:
    def __init__(self, path, run, grant, expires_at, records):
        self._path, self._run, self._grant = path, run, grant
        # For the root-only recovery journal. Never include in operator mirrors.
        self.fingerprint = hashlib.sha256(grant[0]).hexdigest()
        self.expires_at = expires_at
        self._records = records
        self.roles = list(dict.fromkeys(row["note"] for row in records))
        variants = set()
        for row in records:
            name, password = row["username"], row["password"]
            for secret in (name, password, name + ":" + password):
                encoded = base64.b64encode(secret.encode()).decode()
                url_encoded = base64.urlsafe_b64encode(secret.encode()).decode()
                quoted = json.dumps(secret)[1:-1]
                escaped = quoted.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
                variants.update((secret, quote(secret), quote(secret, safe=""), quote(secret, safe="!*'()"),
                                 html.escape(secret), html.escape(secret, quote=False), quoted, escaped,
                                 encoded, encoded.rstrip("="),
                                 url_encoded, url_encoded.rstrip("=")))
        self._sensitive = re.compile("|".join(map(re.escape, sorted(variants, key=len, reverse=True))), re.I)

    def check(self):
        if time.time() >= self.expires_at:
            raise ValueError("Synthetic ARTEX accounts expired.")
        if _private_file(self._path) != self._grant:
            raise ValueError("Synthetic ARTEX accounts withdrawn or changed.")

    def credentials(self):
        """For the native POST body only. Do not copy into the logged task goal."""
        self.check()
        return [row.copy() for row in self._records]

    def redact(self, value):
        """Remove known values and common encodings even outside named secret fields."""
        if isinstance(value, dict):
            return {self.redact(key): self.redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, str):
            return self._sensitive.sub("<redacted>", value)
        return value

    def _request(self, client, task_id, credential_id=None):
        if client.engine != "artex" or not isinstance(task_id, str) or not re.fullmatch("[1-9][0-9]*", task_id):
            raise ValueError("Invalid ARTEX credential owner.")
        try:
            owned_task(client, "artex", self._run, task_id)
            route = f"/api/tasks/{task_id}/credentials"
            if credential_id is None:
                return client.request("GET", route)
            return client.request("DELETE", f"{route}/{credential_id}")
        except TaskMismatch:
            raise
        except APIError:
            # Even a failed cleanup must not forward a body quoting a password.
            raise ValueError("ARTEX credential operation failed.") from None

    def _inventory(self, client, task_id):
        rows = self._request(client, task_id)
        if (not isinstance(rows, list) or any(
                not isinstance(row, dict) or type(row.get("task_id")) is not int or str(row["task_id"]) != task_id
                or type(row.get("id")) is not int or row["id"] <= 0
                or not all(isinstance(row.get(k), str) for k in ("domain", "username", "source", "password"))
                for row in rows) or len({row["id"] for row in rows}) != len(rows)
                or len({(row["domain"], row["username"]) for row in rows}) != len(rows)):
            raise ValueError("Invalid ARTEX credential inventory.")
        return rows

    def verify(self, client, task_id):
        """The HTTP API masks passwords. Verify presence, owner and distinct roles."""
        self.check()
        rows = self._inventory(client, task_id)
        expected = {(r["domain"], r["username"]): r["note"] for r in self._records}
        for row in rows:
            key = row["domain"], row["username"]
            if row["source"] == "agent" and key not in expected:
                continue
            if (row["source"] != "user" or key not in expected or row.get("note") != expected.pop(key)
                    or row["password"] != MASK):
                raise ValueError("ARTEX synthetic account readback mismatch.")
        if expected:
            raise ValueError("ARTEX missing synthetic roles " + ", ".join(sorted(set(expected.values()))) + ".")

    def revoke(self, client, task_id, *, require_complete=False):
        """After egress closure, delete only this grant's rows and verify absence."""
        owned = {(r["domain"], r["username"]) for r in self._records}
        inventory = self._inventory(client, task_id)
        missing = owned - {(r["domain"], r["username"]) for r in inventory if r["source"] == "user"}
        for row in inventory:
            if (row["domain"], row["username"]) in owned:
                reply = self._request(client, task_id, row["id"])
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise ValueError("ARTEX account removal failed.")
        if any((row["domain"], row["username"]) in owned for row in self._inventory(client, task_id)):
            raise ValueError("ARTEX account removal not confirmed.")
        if require_complete and missing:
            # The task becomes visible before ARTEX finishes inserting its accounts.
            # Two empty reads cannot exclude a late write after a lost response.
            raise ValueError("ARTEX credential creation remains unconfirmed. Keep cleanup pending.")

    def remove(self):
        """Unlink this grant only after native cleanup and publication redaction."""
        current = _private_file(self._path)
        if current is not None:
            if current != self._grant:
                raise ValueError("ARTEX account grant changed during cleanup.")
            self._path.unlink()
