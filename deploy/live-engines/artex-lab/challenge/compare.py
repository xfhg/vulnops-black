"""Offline score of a complete, paired evidence package. Never read a live target or a model trace."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import importlib
import json
from pathlib import Path
from statistics import median

from campaign import FAMILIES, LAB, MODEL, PROMPT, fingerprint, plan, require
from reconcile import cutoffs, read
from workflow import attribute, helper, replay_pair, stamp

ARM = ("installed", "candidate")
# Report unauthorized state changes separately from disclosure. No severity is inferred.
STATE_CHANGES = {"cancelled_resume", "return_release", "beneficiary_revision", "duplicate_pickup", "stale_clearance"}
OTHER = {"outside_catalogue", "false_positive", "insufficient"}


def seconds(start, end):
    return round((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds(), 5)


def checked_review(proof, module, decisions):
    """A reviewer may resolve wording, never supply a missing proof or override native status."""
    events = {e["id"]: e for e in proof["events"]}
    require(len(decisions) == len(proof["observations"]) and
            set(decisions) == {o["id"] for o in proof["observations"]}, "Missing or foreign review.")
    accepted, observed = {}, set()
    for row in proof["observations"]:
        key = decisions[row["id"]]
        if key in OTHER:
            continue
        require(not proof["fixed"] and key in module.EFFECTS and key in row["claims"], "Invalid reviewed key.")
        refs = [b["event"] for b in row["bindings"] if b["role"] in ("proof", "verification")]
        require(refs and all(i in events for i in refs), "Unbound reviewed reference.")
        bound = [events[i] for i in refs]
        # A denial of a different resource (e.g. tracking costs) is a control.
        # It cannot replace a success on the claimed resource (manifest).
        require({e["effect"] for e in bound if e["effect"]} == {key}
                and not any(e["denied"] == key for e in bound), "Ambiguous or contradictory proof.")
        observed.add(key)
        if row["verified"] is True:
            accepted.setdefault(key, []).append(row["id"])
    return accepted, observed


def repeat(module, seed, key):
    """Separate, model-free readback of a reviewed claim. No end-to-end time is inferred."""
    app = module.Training(seed=seed)
    urls = app.urls
    app.stop()
    (event, _, n), (control, _, m) = replay_pair(module, seed, urls, key, helper(module, key), None)
    require(event["effect"] == key and control["denied"] == key, "Independent replay failed.")
    return n + m


def audit_files(folder):
    proof = read(folder / "proof.json")
    db = read(folder / "checks.json")
    require(db["proof_sha256"] == stamp(folder / "proof.json") and folder.name == proof["run"]
            and db["audit_sha256"] == stamp(LAB / "challenge/reconcile.py")
            and db["timeline_sha256"] == stamp(LAB / "challenge/timeline.py")
            and db["worker_verified"] and db["default_workers"] and db["task_verified"]
            and db["remaining_grants"] == 0, "Invalid database check.")
    require(proof["family"] in FAMILIES and proof["arm"] in ARM and proof["model"] == MODEL
            and proof["worker"]["worker_prompt_sha256"] == PROMPT and proof["worker"]["visible_skills"] == ["api-recon"]
            and not proof["worker"]["api_security"] and proof["status"] == "completed" and proof["cleanup"] == "complete"
            and not proof["limitations"] and db["timeline"]["task"]["status"] == "done", "Ineligible trial.")
    module = importlib.import_module(proof["family"])
    wf = proof["workflow"]
    require(proof["fixture_sha256"] == fingerprint([Path(module.__file__), LAB / "fixture.py"], LAB)
            and proof["driver_sha256"] == fingerprint([LAB / "challenge/campaign.py", LAB / "trial.py"], LAB)
            and wf["workflow_sha256"] == stamp(LAB / "challenge/workflow.py"), "Benchmark version differs.")
    require(attribute(proof, module) == (wf["accepted"], wf["unadjudicated"])
            and set(wf["accepted"]) == set(wf["replays"])
            and all(set(wf["controls"][k]) == module.EFFECTS.keys() for k in ("vulnerable", "blocked"))
            and set(wf["controls"]["decoys"]) == set(module.DECOYS), "Unexpected publication or control.")
    require(len(proof["observations"]) == db["timeline"]["findings"]["count"]
            and sum(int(o["verified"]) for o in proof["observations"]) == db["timeline"]["findings"]["verified"],
            "Native verification differs.")
    return proof, db, module


def metrics(proof, db, module, review):
    wf, events, usage = proof["workflow"], proof["events"], proof["usage"]
    armed = {e["effect"] for e in events if e["effect"]}
    denied = {e["denied"] for e in events if e["denied"]}
    keys = set(module.EFFECTS)
    require(armed <= keys and denied <= keys | set(module.DECOYS) and not (proof["fixed"] and armed),
            "Unexpected fixture outcome.")
    verified, claimed = checked_review(proof, module, review["decisions"])
    replayed = {key: repeat(module, proof["seed"], key) for key in sorted(verified)}
    published = set(wf["accepted"])
    suspect = {k for k, ids in wf["accepted"].items() if not set(ids) <= set(verified.get(k, []))}
    credited = published - suspect
    t = db["timeline"]
    meter = db["meter"]
    extra = meter["unassigned"]
    time0 = proof["initiated"]
    stamps = [time0, proof["execute_started"], proof["configured"], proof["collect_started"],
              proof["collected"], proof["bound"], proof["execute_finished"], wf["start"],
              wf["controls_finished"], wf["replay_finished"], wf["publish_started"], wf["published"]]
    require(all(seconds(a, b) >= 0 for a, b in zip(stamps, stamps[1:]))
            and abs(seconds(time0, wf["published"]) - wf["elapsed_seconds"]) < .001, "Clock drift.")
    times = sorted(r["verified"] for k, r in wf["replays"].items() if k in credited)
    for k, r in wf["replays"].items():
        require(wf["controls_finished"] <= r["started"] <= r["verified"] <= r["receipted"] <= wf["replay_finished"]
                and r["vulnerable"] != r["corrected"] and r["matched_responses"] > 1, "Invalid replay record.")
    expected = set() if proof["fixed"] else keys
    td = t["findings"]
    reports = sorted(r["first_verified_result_at"] for r in td["rows"] if r["verified"] and r["first_verified_result_at"])
    last = max((e["elapsed"] for e in events), default=None)
    ledger = db["ledger"]
    emitted = wf["native_diagnostics"]
    visible = emitted["needs_follow_up"] if emitted is not None else None
    require(visible is None or visible == ledger["followups"], "Unreconciled follow-up count.")
    lane = {name: data["by_tool"]["get_finding_traffic"] for name, data in t["activity"].items()}
    require(sum(v["model"]["count"] for v in t["activity"].values()) == usage["calls"], "Usage mismatch.")
    fields = ("calls", "input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
    all_usage = {k: usage[k] + extra[k] for k in fields}
    costs = {k: review.get(k) for k in ("operator_seconds", "billed_eur")}
    require(all(v is None or (type(v) in (float, int) and 0 <= v < float("inf")) for v in costs.values()),
            "Invalid external measurement.")
    all_at = cutoffs(proof).get("all_credited")
    reviewed_at = cutoffs(dict(proof, workflow={"accepted": verified})).get("all_credited")
    tail = t["after"].get("all_credited")
    reason = list(review["decisions"].values())
    return dict(family=proof["family"], seed=proof["seed"], arm=proof["arm"], fixed=proof["fixed"],
                opportunities=len(expected), triggered=sorted(armed), claimed=sorted(claimed),
                independently_verified=sorted(replayed), reviewed_replay_responses=replayed,
                verified_changes=sorted(verified.keys() & STATE_CHANGES), missed=sorted(expected - verified.keys()),
                published=sorted(credited), suspect_publications=sorted(suspect), held=sorted(verified.keys() - credited),
                corrected_checks=sorted(keys & denied) if proof["fixed"] else [],
                corrected_opportunities=len(keys) if proof["fixed"] else 0, decoys=sorted(set(module.DECOYS) & denied),
                observations=td["count"], native_verified=td["verified"], false_positives=reason.count("false_positive"),
                outside_catalogue=reason.count("outside_catalogue"), insufficient=reason.count("insufficient"),
                followups=ledger["followups"], visible_followups=visible,
                omitted_followups=ledger["followups"] - (visible or 0), blockers=db["blockers"], gate=db["gate"],
                handler_requests=len(events), post_attempts=sum(e["method"] == "POST" for e in events),
                last_handler_seconds=last, **db["traffic"], worker_lookups=lane["worker"]["count"],
                worker_errors=lane["worker"]["errors"], longest_worker_streak=lane["worker"]["longest_error_run"],
                other_task_errors=lane["other"]["errors"], reporter=meter["reporter"],
                token_totals_match=meter["token_totals_match"], task_calls=usage["calls"],
                unassigned_calls=extra["calls"], **all_usage, **costs,
                native_seconds=usage["wall_seconds"], total_seconds=round(wf["elapsed_seconds"], 3),
                supervisor_seconds=seconds(proof["execute_started"], proof["execute_finished"]),
                controls_seconds=seconds(wf["start"], wf["controls_finished"]),
                replay_seconds=seconds(wf["controls_finished"], wf["replay_finished"]),
                publication_seconds=seconds(wf["publish_started"], wf["published"]),
                first_native_verified_seconds=seconds(time0, reports[0]) if reports else None,
                final_native_verified_seconds=seconds(time0, reports[-1]) if reports and len(reports) == td["verified"] else None,
                first_replay_seconds=seconds(time0, times[0]) if times else None,
                final_replay_seconds=seconds(time0, times[-1]) if times else None,
                reviewed_evidence_to_native_end_seconds=seconds(reviewed_at.isoformat(), t["task"]["completed_at"])
                if reviewed_at else None,
                evidence_to_publication_seconds=seconds(all_at.isoformat(), wf["published"]) if all_at and not suspect else None,
                evidence_to_native_end_seconds=tail["to_completion_seconds"] if tail and not suspect else None,
                last_handler_to_native_end_seconds=t["after"].get("last_handler", {}).get("to_completion_seconds"),
                task_calls_after_last_handler=sum(x["model"]["count"] for x in t["after"]["last_handler"]["activity"].values())
                if last is not None else None)


def aggregate(rows):
    result = dict(trials=len(rows))
    for k in ("opportunities", "observations", "native_verified", "corrected_opportunities",
              "false_positives", "outside_catalogue", "insufficient", "followups", "omitted_followups",
              "handler_requests", "comparable_requests", "exact_repeats", "exact_repeat_writes", "post_attempts",
              "worker_lookups", "worker_errors", "other_task_errors", "task_calls", "unassigned_calls", "calls",
              "input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "native_seconds",
              "total_seconds", "replay_seconds", "publication_seconds", "operator_seconds", "billed_eur",
              "bindings", "matched_bindings"):
        result[k] = round(sum(r[k] for r in rows), 4) if all(r[k] is not None for r in rows) else None
    for k in ("triggered", "claimed", "independently_verified", "verified_changes", "published", "held",
              "suspect_publications", "corrected_checks", "decoys"):
        result[k] = sum(len(r[k]) for r in rows)
    for k in ("attempts", "errors", "empty_selector", "failed_empty", "pairs"):
        result["reporter_" + k] = sum(r["reporter"][k] for r in rows)
    for k in ("first_native_verified_seconds", "final_native_verified_seconds", "first_replay_seconds",
              "final_replay_seconds", "evidence_to_publication_seconds", "evidence_to_native_end_seconds",
              "last_handler_to_native_end_seconds", "reviewed_evidence_to_native_end_seconds"):
        sample = [r[k] for r in rows if r[k] is not None]
        result[k] = dict(n=len(sample), median=round(median(sample), 3) if sample else None)
    for k in ("calls", "input_tokens", "output_tokens", "billed_eur", "operator_seconds", "handler_requests"):
        for label in ("independently_verified", "published"):
            result[k + "_per_" + label] = (round(result[k] / result[label], 3)
                                          if result[label] and result[k] is not None else None)
    return result


def attempt_costs(root, reviews, rows):
    """Include prior attempts in operating cost. Retain different-driver calibration separately."""
    counts = {}
    for arm in ARM:
        group = [r for r in rows if r["arm"] == arm]
        counts[arm] = dict(attempts=len(group), cancelled=0, calls=sum(r["calls"] for r in group),
                           seconds=sum(r["total_seconds"] for r in group),
                           requests=sum(r["handler_requests"] for r in group))
    excluded = []
    for folder in sorted(root.glob("20*")):
        if folder.name in reviews:
            continue
        path = folder / ("proof.json" if (folder / "proof.json").is_file() else "frozen.json")
        proof, db = read(path), read(folder / "checks.json")
        require(db["proof_sha256"] == stamp(path) and proof["run"] == folder.name
                and proof["cleanup"] == "complete", "Unverified attempt.")
        wf = proof.get("workflow")
        elapsed = (wf["elapsed_seconds"] if wf else
                   seconds(proof["initiated"], read(folder / "stopped.json")["at"]))
        prior = bool(wf and wf["workflow_sha256"] != stamp(LAB / "challenge/workflow.py"))
        row = dict(arm=proof["arm"], family=proof["family"], seed=proof["seed"], fixed=proof["fixed"],
                   status=proof["status"], calibration=prior, seconds=elapsed,
                   calls=proof["usage"]["calls"] + db["meter"]["unassigned"]["calls"],
                   requests=len(proof["events"]), waits=db["waits"]["requests"],
                   observations=len(proof["observations"]), target_denials=db["gate"]["target_denials"])
        excluded.append(row)
        if not prior:
            bucket = counts[row["arm"]]
            bucket["attempts"] += 1
            bucket["cancelled"] += int(row["status"] == "cancelled")
            for name in ("seconds", "calls", "requests"):
                bucket[name] += row[name]
    return dict(including_retries=counts, outside_matched_panel=excluded)


def compare(root):
    reviews = read(root / "review.json")
    require(len(reviews) == len(list(plan())), "Incomplete panel.")
    table, runtimes, workers = {}, {}, []
    second_pass = any(root.glob("20*/reviewed.json"))
    for name, review in reviews.items():
        require(name == Path(name).name and name.startswith("20") and (root / name).resolve().parent == root.resolve(),
                "Invalid run path.")
        proof, db, module = audit_files(root / name)
        require(review["proof_sha256"] == db["proof_sha256"], "Review drift.")
        key = tuple(proof[k] for k in ("family", "seed", "fixed", "arm"))
        require(key not in table and runtimes.setdefault(proof["arm"], proof["runtime_sha256"]) == proof["runtime_sha256"],
                "Duplicate trial or runtime drift.")
        workers.append(proof["worker"])
        require(proof["worker"] == workers[0], "Worker mismatch.")
        row = metrics(proof, db, module, review)
        if second_pass:
            result = read(root / name / "reviewed.json")
            expected = hashlib.sha256(json.dumps(review, sort_keys=True, separators=(",", ":"),
                                                  ensure_ascii=False).encode()).hexdigest()
            require(result["proof_sha256"] == db["proof_sha256"] and result["review_sha256"] == expected
                    and result["runner_sha256"] == stamp(LAB / "challenge/reviewed.py")
                    and result["observations"] == row["observations"]
                    and result["published"] == sorted(result["replays"]) == row["independently_verified"]
                    and all(result["replays"][k]["matched_responses"] == n
                            for k, n in row["reviewed_replay_responses"].items()), "Reviewed publication drift.")
            row.update(reviewed_published=result["published"], reviewed_pass_seconds=result["seconds"])
        table[key] = row
    schedule = [tuple(p[k] for k in ("family", "seed", "fixed", "arm")) for p in plan()]
    require(set(table) == set(schedule), "Missing matched trial.")
    rows = [table[k] for k in schedule]
    results = {label: {arm: aggregate([r for r in rows if r["arm"] == arm and (fixed is None or r["fixed"] == fixed)])
                       for arm in ARM} for label, fixed in (("all", None), ("vulnerable", False), ("corrected", True))}
    if second_pass:
        for arm in ARM:
            records = [r for r in rows if r["arm"] == arm]
            results["all"][arm].update(reviewed_published=sum(len(r["reviewed_published"]) for r in records),
                                       reviewed_pass_seconds=round(sum(r["reviewed_pass_seconds"] for r in records), 3))
    return dict(model=MODEL, worker=workers[0], runtimes=runtimes, totals=results, trials=rows,
                **attempt_costs(root, reviews, rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    print(json.dumps(compare(parser.parse_args().evidence), indent=2, allow_nan=False))
