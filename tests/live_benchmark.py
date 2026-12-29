"""Evaluator only. Never import this file into an investigation or send its inventory to an engine."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import statistics

BASE = "0ac3d9a9de59676ee6fdfead84432c6dfeca676a"
CHECKPOINTS = {"baseline": BASE, "stage4": "19e8d737958aed751673b7f452bdd0f40fdfff05",
               "stage5": "0079a51ddef8585664d885a5fa43a93cd86c62d5"}
METHODS = ("direct", "artex", "antifox", "strix", "both")
APPLICATIONS = ("NodeGoat", "VAmPI", "Juice Shop", "WebGoat", "holdout")
PARITY = ("revision", "audit", "advantage", "configuration", "identities", "seed", "permissions",
          "model", "effort", "auth_route", "runtime", "engines")
PHASES = ("setup", "investigation", "replay", "review", "publication", "cleanup")


def schedule(repetition):
    """Rotate methods and version order. The index is not a stopping condition."""
    if type(repetition) is not int or repetition < 1:
        raise ValueError("use a positive repetition number")
    for j, app in enumerate(APPLICATIONS):
        versions = ["baseline", "stage4", "candidate"]
        if app in ("NodeGoat", "VAmPI"):
            versions.insert(2, "stage5")
        for i in range(len(METHODS)):
            method = METHODS[(i + j + repetition - 1) % len(METHODS)]
            for k in range(len(versions)):
                version = versions[(k + i + j + repetition - 1) % len(versions)]
                yield {"application": app, "method": method, "version": version, "repetition": repetition}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def contained(root, ref):
    name = Path(ref)
    if name.is_absolute() or ".." in name.parts or not name.parts:
        raise ValueError("foreign benchmark evidence")
    path = root / name
    if path.resolve() != root.resolve() / name:
        raise ValueError("aliased benchmark evidence")
    return path


def number(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def proof(root, rid, run, scope, outcome):
    replay = read(contained(root, "replays/" + rid + ".json"))
    if (replay["id"] != rid or replay["run"] != run or replay["exit_code"] != 0
            or replay["scope_sha256"] != scope or not replay["result"]["response_urls"]
            or replay["limitation"] or replay["result"]["outcome"] != outcome
            or not replay["helper_artifact"].startswith("replays/" + rid + ".")
            or hashlib.sha256(contained(root, replay["helper_artifact"]).read_bytes()).hexdigest() != replay["script_sha256"]):
        raise ValueError("invalid replay")
    if replay.get("parts_sha256") or "parts" in replay:
        if sha(replay["parts"]) != replay["parts_sha256"]:
            raise ValueError("replay manifest differs")
        for index, part in enumerate(replay["parts"], 1):
            if (part["path"] != f"replays/{rid}-{index}.part"
                    or sha(read(contained(root, part["path"]))) != part["sha256"]):
                raise ValueError("replay evidence changed")
    return replay


def adjudicate(entry, directory):
    """Use a separate review against frozen, already published evidence in every arm."""
    root = contained(directory, entry["publication"])
    results, metrics = read(root / "results.json"), read(root / "metrics.json")
    comparison = metrics["comparison"]
    if comparison["mode"] != "verify" or comparison["engine"] != entry["method"]:
        raise ValueError("wrong publication for trial")
    if entry["version"] in CHECKPOINTS and entry["commit"] != CHECKPOINTS[entry["version"]]:
        raise ValueError("frozen checkpoint changed")
    if entry["operator_minutes"] is not None and not number(entry["operator_minutes"]):
        raise ValueError("invalid operator time")
    if any(not entry["controls"].get(k) for k in PARITY):
        raise ValueError("incomplete controls (use 'none' for an absent linked audit)")
    if any(not number(entry["seconds"][phase]) for phase in PHASES):
        raise ValueError("invalid phase duration")
    selected = {c: row for row in results["results"] for c in row["cases"]}
    if not selected or len(selected) != sum(len(row["cases"]) for row in results["results"]) or set(selected) != set(entry["review"]):
        raise ValueError("adjudicate every selected claim")
    by_case = {c: row["replays"] for row in read(root / "case-replays.json") for c in row["cases"]}
    if set(by_case) != set(selected):
        raise ValueError("incomplete case-to-replay mapping")
    related = defaultdict(list)
    for discovery in results.get("related_discoveries", []):
        if discovery["outcome"] != "reproduced" or discovery["relationship"] == "unrelated":
            continue
        for origin in discovery["origins"]:
            if origin["case"] not in selected:
                raise ValueError("foreign discovery origin")
            for rid in discovery["replays"]:
                related[origin["case"], rid].append(discovery)
    scope_hash = read(root / "scope.json")["sha256"]
    effects, counts, chains = set(), Counter(), set()
    credited = {}
    engine_reviews = {r["observation_id"]: r for r in read(root / "engine-reviews.json")}
    observations = {r["id"]: r for r in read(root / "observations.json")}
    receipts = read(root / "engine-runs.json")["receipts"]
    expected = {"both": ["artex", "antifox"], "direct": []}.get(entry["method"], [entry["method"]])
    assignments = defaultdict(list)
    for receipt in receipts:
        assignments[receipt["run"]].append(receipt["engine"])
    if (expected and results["run"] not in assignments or any(v != expected for v in assignments.values())):
        raise ValueError("missing or incorrect engine assignment")
    if any(r["cleanup"] != "complete" or r["scope_sha256"] != scope_hash for r in receipts):
        raise ValueError("incomplete cleanup or wrong scope")
    for case, review in entry["review"].items():
        outcome = review["outcome"]
        if outcome not in ("reproduced", "contradicted", "unresolved") or not review["reason"].strip():
            raise ValueError("missing independent determination")
        if type(review["executable"]) is not bool or type(review["chain"]) is not bool:
            raise ValueError("record the independent executable and chain determinations")
        if outcome != "unresolved" and (not review["executable"] or not by_case[case]):
            raise ValueError("a decisive claim requires matching executable evidence")
        if outcome == "reproduced" and not any(e["receipt"] in by_case[case] for e in review["effects"]):
            raise ValueError("missing reviewed consequence for original claim")
        if outcome == "contradicted":
            if review.get("control_receipt") not in by_case[case]:
                raise ValueError("missing independent control")
            proof(root, review["control_receipt"], results["run"], scope_hash, outcome)
        counts[outcome] += 1
        counts["avoidable_exclusions"] += int(bool(review.get("avoidable_exclusion")))
        counts["recovered_gaps"] += int(bool(review.get("recovered_gap")))
        counts["executable"] += int(review["executable"])
        if review["chain"]:
            counts["chains"] += 1
            if outcome == "reproduced":
                chains.add(case)
        original = selected[case]["outcome"]
        if original != outcome and original != "unresolved":
            counts["overturned_" + original] += 1
        for effect in review["effects"]:
            rid = effect["receipt"]
            extra = related[case, rid]
            if (rid not in by_case[case] and not extra) or Path(rid).name != rid:
                raise ValueError("unlinked evidence")
            replay = proof(root, rid, results["run"], scope_hash, "reproduced")
            if extra:
                measured = json.loads(replay["result"]["observation"]).get("related", [])
                extra = [d for d in extra if any(m["case"] == case and m["effect"] == d["effect"]
                                               and all(m[k] == v for k, v in d["proof"].items()) for m in measured)]
                if not extra and rid not in by_case[case]:
                    raise ValueError("unmeasured related consequence")
            if type(effect["material"]) is not bool or not effect["reason"].strip():
                raise ValueError("explain materiality independently")
            if effect["material"]:
                if not effect["effect_id"].strip():
                    raise ValueError("missing common consequence identifier")
                effects.add(effect["effect_id"])
                for oid in effect.get("observations", []):
                    source = observations[oid]
                    linked = engine_reviews[oid]
                    native = next(r for r in receipts if r["engine"] == source["engine"] and r["task_id"] == source["task_id"])
                    original = (case in linked["cases"] and rid in linked["replays"] and linked["outcome"] == "reproduced")
                    recorded = any(c["case"] == case and c["observation_id"] == oid and c["replay"] == rid
                                   and c["task"] == native["task_id"] and c["assignment"] == native["run"]
                                   for c in metrics.get("attributed_contributions", []))
                    if (not (original or any(oid in d["observations"] for d in extra))
                            or ("attributed_contributions" in metrics and not recorded)
                            or not native["finished_at"]
                            or datetime.fromisoformat(native["finished_at"]) > datetime.fromisoformat(replay["started_at"])
                            or not effect.get("contribution", "").strip()):
                        raise ValueError("unsubstantiated engine attribution")
                    credited.setdefault(effect["effect_id"], set()).add(oid)
    return dict(run=results["run"], selected=sorted(selected), counts=dict(counts),
                proven_chains=sorted(chains), material=sorted(effects),
                elapsed=sum(entry["seconds"][p] for p in PHASES), operator_minutes=entry["operator_minutes"],
                contributions={k: sorted(v) for k, v in credited.items()}, resources=metrics.get("resources"),
                usage=metrics.get("model_usage"), interventions=entry["interventions"])


def compare(direct, trial):
    if (trial["controls"] != direct["controls"] or trial["commit"] != direct["commit"]
            or trial["selected"] != direct["selected"]):
        return {"result": "inconclusive", "reason": "unmatched conditions"}
    gained = sorted(set(trial["material"]) - set(direct["material"]))
    lost = sorted(set(direct["material"]) - set(trial["material"]))
    a, b = direct["operator_minutes"], trial["operator_minutes"]
    if any(t is not None and not number(t) for t in (a, b)):
        raise ValueError("invalid operator time")
    saving = (a - b) / a if a and b is not None else None
    outcome = ("met" if gained or (saving is not None and saving >= .25)
               else "inconclusive" if saving is None else "not_met")
    return {"result": outcome, "added_effects": gained, "lost_effects": lost, "time_saved_fraction": saving,
            "engine_contributions": {e: trial.get("contributions", {}).get(e, []) for e in gained},
            "blocks_release": False}


def evaluate(path):
    trials, runs, instances, workspaces = {}, set(), set(), set()
    data = read(path)
    samples = defaultdict(list)
    for entry in data:
        key = tuple(entry[k] for k in ("application", "version", "repetition", "method"))
        if key in trials or not any(all(entry[k] == v for k, v in row.items()) for row in schedule(entry["repetition"])):
            raise ValueError("invalid or duplicate trial")
        trials[key] = trial = dict(entry)
        if entry["status"] not in ("complete", "blocked", "failed_start", "interrupted", "pending"):
            raise ValueError("unrecognized trial disposition")
        if entry["status"] != "complete":
            if not entry["reason"]:
                raise ValueError("explain incomplete trials")
            continue
        trial.update(adjudicate(entry, path.parent))
        for value, seen in ((trial["run"], runs), (trial["instance"], instances), (trial["workspace"], workspaces)):
            if not value or value in seen:
                raise ValueError("shared publication, instance or workspace")
            seen.add(value)
        samples[(key[0], key[1], key[3])].append(trial["counts"].get("reproduced", 0) / len(trial["selected"]))
    for key, trial in trials.items():
        direct = trials.get((*key[:-1], "direct"))
        if key[-1] != "direct" and trial["status"] == "complete":
            trial["operator_value"] = (compare(direct, trial) if direct and direct["status"] == "complete"
                                       else {"result": "inconclusive", "reason": "missing direct trial"})
    matched_stages = []
    for (app, version, rep, method), trial in trials.items():
        if trial["status"] != "complete" or version == "baseline":
            continue
        earlier = "stage4" if version == "stage5" else "baseline"
        previous = trials.get((app, earlier, rep, method))
        if not previous or previous["status"] != "complete":
            continue
        matched = trial["controls"] == previous["controls"] and trial["selected"] == previous["selected"]
        matched_stages.append({"application": app, "repetition": rep, "method": method,
                               "from": earlier, "to": version, "matched": matched,
                               "new_effects": sorted(set(trial["material"]) - set(previous["material"])) if matched else None,
                               "lost_effects": sorted(set(previous["material"]) - set(trial["material"])) if matched else None})
    return {"status_counts": dict(Counter(r["status"] for r in data)), "paired_versions": matched_stages,
            "trials": list(trials.values()), "claim_reproduction": [
        {"application": k[0], "version": k[1], "method": k[2], "n": len(v), "mean": statistics.mean(v),
         "sample_sd": statistics.stdev(v) if len(v) > 1 else None, "range": [min(v), max(v)]}
        for k, v in samples.items()]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--schedule", type=int, metavar="REPETITION")
    action.add_argument("--evaluate", type=Path, metavar="REVIEWS")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.evaluate) if args.evaluate else list(schedule(args.schedule)), indent=2))
