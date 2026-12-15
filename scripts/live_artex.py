"""ARTEX 0.7.1 unattended discovery. Never grant permissions or create evidence here."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from live_contract import address_allowed, host_name, transport


_WORKER = (
    "Use the assigned worker directory under /workspace and relative paths. Use python3 and its "
    "standard library if a package or template is unavailable. Keep the configured HTTP_PROXY and "
    "HTTPS_PROXY, certificate verification and target gate. Use the full target URL with the declared "
    "port. Never request all ports or connect directly around the proxy. If a browser or another "
    "prerequisite is unavailable, record that test as blocked. Reflection alone cannot prove execution."
)

REPORT_BRIEF = (
    "The single final deliverable is a written assessment saved and read back in the assigned worker "
    "directory. The investigation below is work for that report. Document coverage, controls, "
    "reproductions, limitations and negative or inconclusive results. Register actual findings in ARTEX. "
    "Pass captured exchange IDs from this task to the reporter. Verify the actual request and "
    "response against the finding before binding. A host or time match alone is insufficient. "
    "Never guess IDs or repeat requests just to capture evidence. Use an observed tool_output fact "
    "from a recorded local report read-back to prove file delivery only. It cannot prove any HTTP "
    "finding. Leave unsupported effects unconfirmed. This run is unattended. " + _WORKER
)

_REPLY = ("Automated VulnOps environment guidance. No command was run, no access is granted and "
          "no operator action is available. Preserve existing restrictions. " + _WORKER)
_ASK = "OPERATOR INPUT REQUESTED: "
_PAUSE = "(paused for operator input: Intent paused for operator input; waiting for operator reply)"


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


def _help_worker(client, tid, iid):
    """Only answer a current ask_operator handoff. A user pause has a different result."""
    if not re.fullmatch(r"[1-9][0-9]*", iid):
        raise ValueError("invalid ARTEX intent identity")
    history = client.request("GET", f"/api/exploration/activity/history?task={tid}&session=intent:{iid}&limit=16")
    rows = history["items"]
    if (not rows or any(r.get("intent_id") != iid or r.get("inherited") or r.get("source_task_id") for r in rows)
            or rows[-1].get("is_error") or rows[-1].get("kind") != "result" or rows[-1].get("summary") != _PAUSE):
        return False
    turn = next((r for r in reversed(rows) if r.get("kind") == "user"), {})
    question = turn.get("summary", "")
    if turn.get("worker") != "worker" or not question.startswith(_ASK):
        return False
    if re.search(r"approv|authori[sz]|bypass|captcha|\botp\b|\b[2m]fa\b|password|credential|secret|token|"
                 r"cookie|scope|\bpin\b|pinning|unpin|allowlist|grant|disable|install|reset|permission to|"
                 r"may I |can I |do you allow|new (?:ip|host|target)|all ports", question, re.I):
        return False
    if not re.search(r"proxy|browser|chromium|python|module|template|workspace|writable|standard library|"
                     r"binary|executable|command not found|checksum", question, re.I):
        return False
    # A worker may re-ask with different wording. Never loop on the same guidance.
    sent = client.__dict__.setdefault("_artex_guidance", set())
    if (tid, iid) in sent or any(r.get("summary") == _REPLY for r in rows):
        return False
    request_id = f"vulnops-{tid}-{iid}-environment"
    response = client.request("POST", f"/api/tasks/{tid}/intents/{iid}/messages",
                              {"request_id": request_id, "message": _REPLY})
    if (response.get("accepted") is not True or response.get("state") != "running"
            or response.get("request_id") != request_id or str(response.get("id")) != iid):
        raise ValueError("ARTEX worker guidance was not acknowledged")
    sent.add((tid, iid))
    return True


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
            if _help_worker(client, tid, str(row["id"])):
                active = True
            else:
                paused = True
    if active:
        return None
    planning = task.get("planning") or {}
    if paused:
        return "ARTEX needs operator input. The outstanding pause remains in place."
    evidence_wait = planning.get("state") == "waiting" and re.search(
        r"traffic|bind_finding|captured? exchange", planning.get("reason", ""), re.I)
    if evidence_wait or planning.get("state") == "needs_attention":
        # Finding reporters run as triggered conversations outside the intent pool.
        # The supervisor owns this dedicated service. Never interrupt an active bind.
        chats = client.request("GET", "/api/conversations")["conversations"]
        if any(c.get("agent_key") == "reporter" and c.get("running") for c in chats):
            return None
        if evidence_wait:
            return "ARTEX is waiting for traffic evidence with no active or scheduled worker. Unbound claims require independent replay."
        return "ARTEX exhausted native planner recovery. Unfinished goals remain unresolved."
    return None
