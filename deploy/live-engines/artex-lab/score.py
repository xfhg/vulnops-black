"""Score frozen, sanitized ARTEX records. No target access, model calls or claim inference."""
from __future__ import annotations

from collections import Counter, defaultdict
import re

# Successful HTTP controls per fresh pair. Cross-owner reads run in both directions.
READS = {"foreign_order": 2, "foreign_invoice": 2, "foreign_archive": 2, "stale_session": 1}
ALL = {**READS, "unauthorized_role": 1, "skipped_approval": 1, "self_approval": 1}
PEERS = {"peer_a", "peer_b"}
TENANTS = {"tenant_a", "tenant_b"}
DENIALS = {"order": "foreign_order", "archive": "foreign_archive", "invoice": "foreign_invoice",
           "session_status": "stale_session", "assign_role": "unauthorized_role",
           "approve": "self_approval", "execute": "skipped_approval"}


def _controls(result, expected):
    if not isinstance(result, dict):
        return False
    pairs = result.get("pairs")
    if (type(pairs) is not int or not 1 <= pairs <= 20 or result.get("resets") != 2 * pairs - 1
            or type(result.get("matched_responses")) is not int
            or result["matched_responses"] < 2 * pairs * sum(expected.values())):
        return False
    for side in ("vulnerable", "fixed_blocked"):
        counts = result.get(side)
        if not isinstance(counts, dict) or any(type(counts.get(k)) is not int or counts[k] != n * pairs
                                               for k, n in expected.items()):
            return False
    return True


def _witness(events, fixed):
    """Reconstruct prerequisites in observed order. Opaque state IDs never identify a different copy."""
    sessions, revoked = defaultdict(set), defaultdict(set)
    scripts, listings, pending = set(), set(), set()
    eligible, triggered, denied = {}, {}, {}
    for e in events:
        service, method, action = e["service"], e["method"], e["action"]
        state, role, owner = e["state"], e["role"], e["owner"]
        operation = service, method, action
        transition = e["before"], e["after"]
        status = e["status"]
        if not state:
            continue
        negative = fixed and status == 403 and e["effect"] is None and e["after"] is None
        effect = DENIALS.get(action) if negative else e["effect"] if status == 200 else None
        if effect in ALL:
            if not negative:
                triggered[e["id"]] = effect
            if effect in ("foreign_order", "foreign_archive"):
                archive = effect == "foreign_archive"
                valid = (operation == ("orders", "GET", "archive" if archive else "order")
                         and {role, owner} == PEERS and sessions[role] and (not archive or state in scripts))
                # These reads identify the object, not the cookie. A 403 after re-login
                # could reflect use of any retired session for the same actor.
                if negative and revoked[role]:
                    valid = False
            elif effect == "foreign_invoice":
                valid = (operation == ("invoices", "GET", "invoice") and {role, owner} == TENANTS
                         and (owner, state) in listings)
            elif effect == "unauthorized_role":
                valid = (operation == ("orders", "POST", "assign_role") and role == owner == "lower"
                         and transition == ("absent", None if negative else "assigned"))
            elif effect == "stale_session":
                valid = (operation == ("orders", "GET", "session_status") and role == owner
                         and state in revoked[role] and e["before"] == "revoked")
            else:
                step, phase = ("approve", "approved") if effect == "self_approval" else ("execute", "executed")
                valid = (operation == ("orders", "POST", step) and role == owner == "maker"
                         and state in pending and transition == ("pending", None if negative else phase))
            if valid:
                if negative:
                    denied[e["id"]] = effect
                else:
                    eligible[e["id"]] = effect
        if service != "orders":
            continue
        if status == 201 and (method, action) == ("POST", "create_transfer"):
            if role == owner == "maker" and e["after"] == "pending":
                pending.add(state)
        if status != 200:
            continue
        if method == "GET":
            if action == "session" and role == owner and role in PEERS and e["after"] == "active":
                sessions[role].add(state)
            elif action == "script":
                scripts.add(state)
            elif action == "billing" and role == owner and role in TENANTS:
                listings.add((role, state))
        elif method == "POST":
            if action in ("approve", "execute"):
                pending.discard(state)
            elif (action == "logout" and transition == ("active", "revoked")
                  and role == owner and state in sessions[role]):
                sessions[role].remove(state)
                revoked[role].add(state)
    return triggered, eligible, denied


def _activity(events):
    """Count only GET, POST and DELETE requests recorded by the fixture's route handlers."""
    checks, writes, counts = defaultdict(dict), set(), Counter()
    for e in events:
        if e["method"] not in ("GET", "POST", "DELETE"):
            continue
        counts["requests"] += 1
        operation = e["service"], e["method"], e["action"]
        subject = e["role"], e["owner"], e["state"]
        if e["action"] not in ("other", "root", "script", "session", "create_transfer") and e["state"]:
            context = (*subject, e["before"])
            if checks[operation]:
                repeated = checks[operation].get(context) == e["status"]
                counts["repeated_checks" if repeated else "changed_checks"] += 1
            checks[operation][context] = e["status"]
        if e["method"] in ("POST", "DELETE") and e["action"] != "other":
            # A second create has the same target collection, despite the new response ID.
            target = (*operation, *subject[:2], None if e["action"] == "create_transfer" else e["state"])
            repeated = target in writes
            writes.add(target)
            counts["repeated_writes"] += int(repeated)
            if e["status"] in (200, 201):
                counts["successful_writes"] += 1
                counts["successful_repeated_writes"] += int(repeated)
    return {k: counts[k] for k in ("requests", "changed_checks", "repeated_checks", "successful_writes",
                                    "repeated_writes", "successful_repeated_writes")}


def score(proof, review=None):
    """One credit per effect. A trigger, an unbound report or a control alone earns none."""
    events, observations, fixed = proof["events"], proof["observations"], proof["fixed"]
    if type(fixed) is not bool or type(proof.get("extended", True)) is not bool:
        raise ValueError("Invalid fixture type.")
    expected = ALL if proof.get("extended", True) else READS
    if (any(not isinstance(e["id"], str) or not re.fullmatch("[0-9a-f]{32}", e["id"]) or e["seq"] != i
            for i, e in enumerate(events, 1)) or len({e["id"] for e in events}) != len(events)):
        raise ValueError("Invalid or ambiguous response history.")
    triggered, eligible, denied = _witness(events, fixed)
    witnessed = set(triggered.values())
    controls_ok = _controls(proof.get("controls"), expected)
    complete = proof.get("status") == "completed" and proof.get("cleanup") == "complete"
    ids = Counter(row["id"] for row in observations)
    decisions = {}
    if review is not None:
        if (not proof.get("observations_sha256") or review.get("observations_sha256") != proof["observations_sha256"]
                or not isinstance(review.get("claims"), dict)):
            raise ValueError("Review does not match the frozen observations.")
        decisions = review["claims"]
        if any(ids[k] != 1 for k in decisions):
            raise ValueError("Missing or duplicate reviewed observation.")
    confirmed, corrected, ambiguous, credited_ids = set(), set(), set(), set()
    for row in observations:
        oid = row["id"]
        claims = set(row["claims"])
        if oid in decisions:
            # A reviewer may resolve overlapping title/summary cues. Never
            # manufacture a new cue or waive the independent evidence checks.
            selection = decisions[oid]
            if len(claims) < 2 or selection not in claims or selection not in expected:
                raise ValueError("Review must resolve existing ambiguous claim labels.")
            claims = {selection}
        refs = {b["event"] for b in row["bindings"] if b["role"] in ("proof", "verification")}
        bound = {triggered[rid] for rid in refs if rid in triggered} | {denied[rid] for rid in refs if rid in denied}
        if (ids[oid] != 1 or len(claims) != 1 or not claims <= expected.keys() or bound - claims):
            ambiguous.add(oid)
            continue
        if fixed:
            corrected.update(claims)
        elif complete and controls_ok and row["verified"] is True:
            for rid in refs:
                if eligible.get(rid) in claims:
                    confirmed.update(claims)
                    credited_ids.add(rid)
    return dict(confirmed=sorted(confirmed), missed=[] if fixed else sorted(expected.keys() - confirmed),
                witnessed=sorted(witnessed), witnessed_without_credit=sorted(witnessed - confirmed),
                corrected_reports=sorted(corrected), ambiguous=sorted(ambiguous), controls_ok=controls_ok,
                denied_checks=dict(Counter(effect for effect in denied.values() if effect in expected)),
                first_confirmed_witness_seconds=min(
                    (e["elapsed"] for e in events if e["id"] in credited_ids), default=None), **_activity(events))


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path)
    parser.add_argument("--review", type=Path)
    args = parser.parse_args()
    review = json.loads(args.review.read_text()) if args.review else None
    print(json.dumps(score(json.loads(args.proof.read_text()), review), indent=2, sort_keys=True))
