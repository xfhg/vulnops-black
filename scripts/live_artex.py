"""ARTEX 0.7.1 unattended discovery. Never grant permissions or create evidence here."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from live_contract import address_allowed, host_name, transport


def deny_outside(data, target):
    """Only for an isolated, pending target-gate request already matched to this task."""
    port = target.get("port")
    host = target.get("host")
    if (target.get("outcome") != "requested" or target.get("reason") != "no_pin"
            or target.get("pin_id") or target.get("pin_version") or target.get("pinned_ips") or target.get("redirect_from")
            or type(port) is not int or not 0 <= port <= 65535 or not isinstance(host, str) or not host):
        return False
    try:
        name = host_name(host)
    except ValueError:
        return False
    if port == 0:  # db/intercept_detail.go defines 0 as an undeclared port.
        return True
    for route in data["endpoints"]:
        url = urlsplit(route["url"])
        if (host_name(url.hostname), transport(url)[1]) == (name, port):
            # An IP change, missing resolution or prior refusal requires operator review.
            return False
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        # A legacy CIDR can include a DNS endpoint without listing its name.
        # Do not resolve the worker's input or decide ambiguous requests here.
        return not any((row.get("host") == name or "cidr" in row)
                       and any(a <= port <= b for a, b in row["ports"]) for row in data["scope"]["targets"])
    return not any(address_allowed(data["scope"], address, proto, port) for proto in ("tcp", "udp"))


def _intents(client, tid):
    # The paged API includes read-only history from other tasks.
    route = f"/api/exploration/intents?task={tid}&page=1&limit=100"
    before = None
    while True:
        page = client.request("GET", route + (f"&before={before}" if before else ""))
        for row in page["items"]:
            if row.get("type") == "intent" and not row.get("inherited") and not row.get("source_task_id"):
                yield row
        if not page["has_more"]:
            return
        cursor = int(page["items"][-1]["id"]) if page["items"] else 0
        if cursor <= 0 or (before is not None and cursor >= before):
            raise ValueError("invalid ARTEX intent history cursor")
        before = cursor


def attend(client, task, data):
    """Return a limitation on a blocked task, otherwise let native planning continue."""
    if task.get("status") != "running" or task.get("paused") or task.get("queued"):
        return None
    tid = str(task["id"])
    if not re.fullmatch(r"[1-9][0-9]*", tid) or task.get("name") != f"vulnops-{data['run']}-artex":
        raise ValueError("ARTEX task ownership changed")
    if task.get("target_gate") is not True:
        return "ARTEX target gate is not active."
    active = bool(task.get("in_flight"))
    paused = False
    for row in _intents(client, tid):
        if row.get("state") in {"open", "running"}:
            active = True
        if row.get("state") == "paused":
            paused = True
    if active:
        return None
    planning = task.get("planning") or {}
    # A worker handoff pauses that intent only. The native planner can
    # still dispatch other goals and reconsider scheduled prerequisites.
    if planning.get("state") == "needs_attention" or (
            paused and planning.get("state") == "waiting" and not planning.get("next_check_at")):
        # Finding reporters run as triggered conversations outside the intent pool.
        # The supervisor owns this dedicated service. Never interrupt an active bind.
        chats = client.request("GET", "/api/conversations")["conversations"]
        if any(c.get("agent_key") == "reporter" and c.get("running") for c in chats):
            return None
        if paused:
            return "ARTEX needs operator input. The outstanding pause remains in place."
        return "ARTEX exhausted native planner recovery. Unfinished goals remain unresolved."
    return None
