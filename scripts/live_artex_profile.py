"""Reversible ARTEX 0.7.1 worker settings under the supervisor's exclusive host lock."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

from live_contract import atomic_json, checked_json

PROFILE = "vulnops-unattended-v1"
JOURNAL = "artex-profile.json"
WORKER = "/api/agents/worker"
VISIBILITY = "/api/visibility/skill/"

# The qualified Open Lab build. A different template needs review before we
# rewrite its handoff. A different SKILL.md can also activate new MCP tools.
PROMPT_SHA256 = "fb6d0e0419546a03a17a4f510eb89a768b272cec5c39e44a1e0f7f9f51cc85c5"
SKILL_SHA256 = {
    "api-recon": "64d980d3417cae29de9678b35be93100db8e78c889e74daea7d0a07da8270573",
    "api-security": "39e9fa78a592e1e3eb8154a053dce9bffb2372f0f4bf4b9788e624b48ca864a3",
}


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _unattended(original):
    # Keep the first-failure stop rule and use identical instructions for
    # both arms. Only the skill registry differs between the two profiles.
    prefix, _, block = original.rpartition("Operator handoff on environmental blocks:")
    stop, _, handoff = block.partition("\n- Call ask_operator ")
    if not prefix or not handoff or "ask_operator" in prefix + stop:
        raise ValueError("unexpected ARTEX worker handoff")
    return (prefix + "Unattended work (" + PROFILE + ")" + stop +
            "\n- Limit all work, including any skill instructions, to this intent and the scope and objective "
            "of the authorized application tests. No credential guessing or cryptographic testing."
            "\n- Use the Skill tool to load api-recon before API discovery. If api-security is visible, "
            "load it with Skill before API access-control tests."
            "\n- For any block or missing prerequisite, stop the affected work. Call record_fact with "
            "a facts item containing intent_id, outcome=blocked and the specific revisit_condition. Begin "
            "summary with exactly one of [blocked-prerequisite:account], [blocked-prerequisite:role], "
            "[blocked-prerequisite:approval] or [blocked-prerequisite:other], then identify the affected "
            "action and missing prerequisite. Never disclose secrets, invent credentials, seek interactive "
            "input or bypass a block. Continue only independent work in this intent, then return to the planner.")


def _valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value)


def _worker(client, expected=None):
    data = client.request("GET", WORKER)
    agent = data["agent"]
    if (agent["key"] != "worker" or not _valid_id(agent["id"])
            or (expected is not None and agent["id"] != expected)):
        raise ValueError("ARTEX worker identity mismatch")
    return data


def _bindings(client):
    agents = client.request("GET", VISIBILITY + "api-security")["agents"]
    if not isinstance(agents, list) or not all(_valid_id(a) for a in agents):
        raise ValueError("invalid ARTEX skill visibility")
    return set(agents)


def _set_visibility(client, worker, visible):
    client.request("POST", VISIBILITY + "toggle",
                   {"agent_id": worker, "skill_name": "api-security", "visible": visible})


def _verify(client, data, prompt, agents):
    visible = data["agent"]["id"] in agents
    skills = ["api-recon", "api-security"] if visible else ["api-recon"]
    if sorted(data["visibility"]["skill"]) != skills or _bindings(client) != agents:
        raise ValueError("ARTEX worker skill visibility mismatch")
    # 0.7.1 returns the complete history newest first. Even restoration
    # creates a new version, so verify its exact contents and report its ID.
    latest = data["versions"][0]
    version = latest["version"]
    if (type(version) is not int or version < 1 or data["prompt"] != prompt or latest["template_text"] != prompt):
        raise ValueError("ARTEX worker prompt mismatch")
    return {"profile": PROFILE, "worker_prompt_version": version, "worker_prompt_sha256": _sha(prompt),
            "visible_skills": skills, "api_security": visible}


def pending(state):
    path = Path(state) / JOURNAL
    return path.exists() or path.is_symlink()


def restore(client, state):
    """Replay the undo record after completion, cancellation or interrupted startup."""
    if not pending(state):
        return
    path = Path(state) / JOURNAL
    saved = checked_json(path)
    worker = saved["worker"]
    if (saved["profile"] != PROFILE or not _valid_id(worker) or not isinstance(saved["agents"], list)
            or not all(_valid_id(a) for a in saved["agents"])):
        raise ValueError("invalid ARTEX worker recovery record")
    previous = set(saved["agents"])
    data = _worker(client, worker)
    try:
        if (worker in _bindings(client)) != (worker in previous):
            _set_visibility(client, worker, worker in previous)
    finally:
        # Try both repairs independently. Never replace an unrelated edit.
        original = next((v["template_text"] for v in data["versions"]
                         if _sha(v["template_text"]) == PROMPT_SHA256), None)
        if original is None:
            raise ValueError("original ARTEX worker prompt unavailable")
        if data["prompt"] != original:
            if data["prompt"] != _unattended(original):
                raise ValueError("ARTEX worker prompt changed outside the run")
            client.request("PUT", WORKER + "/prompt", {"template": original, "note": "Restore " + PROFILE})
    _verify(client, _worker(client, worker), original, previous)
    path.unlink()


def apply(client, state, *, api_security=True):
    """Run after prepare_settings disables interactive handoff and before dispatch."""
    restore(client, state)
    if type(api_security) is not bool:
        raise ValueError("invalid ARTEX skill selection")
    data = _worker(client)
    worker = data["agent"]["id"]
    original = data["prompt"]
    if data["agent"]["enabled"] is not True or _sha(original) != PROMPT_SHA256:
        raise ValueError("ARTEX worker disabled or prompt differs from the qualified build")
    previous = _bindings(client)
    _verify(client, data, original, previous)
    tools = client.request("GET", "/api/tools")["tools"]
    ask = [row for row in tools if row["key"] == "ask_operator"]
    if len(ask) != 1 or ask[0]["system"] is not True or (ask[0]["enabled"] and "worker" in ask[0]["agents"]):
        raise ValueError("ARTEX unattended worker handoff is not disabled")
    for skill in (["api-recon", "api-security"] if api_security else ["api-recon"]):
        item = client.request("GET", f"/api/skills/{skill}/files/SKILL.md")
        if _sha(item["content"]) != SKILL_SHA256[skill]:
            raise ValueError(f"ARTEX {skill} differs from the qualified build")
    prompt = _unattended(original)
    desired = previous | {worker} if api_security else previous - {worker}
    # No templates or credentials in the journal. Recover the exact preimage
    # from ARTEX's versioned prompt history, even after a lost PUT response.
    atomic_json(Path(state) / JOURNAL, {"profile": PROFILE, "worker": worker, "agents": sorted(previous)})
    try:
        client.request("PUT", WORKER + "/prompt", {"template": prompt, "note": PROFILE})
        if desired != previous:
            _set_visibility(client, worker, api_security)
        return _verify(client, _worker(client, worker), prompt, desired)
    except BaseException:
        restore(client, state)
        raise
