"""Evaluator only. Never import this file into an investigation or send its inventory to an engine."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import statistics

BASE = "0ac3d9a9de59676ee6fdfead84432c6dfeca676a"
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


def adjudicate(entry, directory):
    """Use a separate review against frozen, already published evidence in every arm."""
    root = directory / entry["publication"]
    results, metrics = read(root / "results.json"), read(root / "metrics.json")
    comparison = metrics["comparison"]
    if comparison["mode"] != "verify" or comparison["engine"] != entry["method"]:
        raise ValueError("wrong publication for trial")
    if entry["version"] == "baseline" and entry["commit"] != BASE:
        raise ValueError("baseline changed")
    if any(not entry["controls"].get(k) for k in PARITY):
        raise ValueError("incomplete controls (use 'none' for an absent linked audit)")
    if any(entry["seconds"][phase] < 0 for phase in PHASES):
        raise ValueError("invalid phase duration")
    selected = {c: row for row in results["results"] for c in row["cases"]}
    if not selected or set(selected) != set(entry["review"]):
        raise ValueError("adjudicate every selected claim")
    by_case = {c: row["replays"] for row in read(root / "case-replays.json") for c in row["cases"]}
    effects, counts, chains = set(), Counter(), set()
    for case, review in entry["review"].items():
        outcome = review["outcome"]
        if outcome not in ("reproduced", "contradicted", "unresolved") or not review["reason"].strip():
            raise ValueError("missing independent determination")
        counts[outcome] += 1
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
            if rid not in by_case[case] or Path(rid).name != rid:
                raise ValueError("unlinked evidence")
            replay = read(root / "replays" / (rid + ".json"))
            if (replay["id"] != rid or replay["run"] != results["run"] or replay["exit_code"] != 0
                    or replay["limitation"] or replay["result"]["outcome"] != "reproduced"
                    or hashlib.sha256((root / replay["helper_artifact"]).read_bytes()).hexdigest() != replay["script_sha256"]):
                raise ValueError("invalid replay")
            if effect["material"]:
                if not effect["effect_id"].strip():
                    raise ValueError("missing common consequence identifier")
                effects.add(effect["effect_id"])
    return dict(run=results["run"], selected=sorted(selected), counts=dict(counts),
                proven_chains=sorted(chains), material=sorted(effects),
                elapsed=sum(entry["seconds"][p] for p in PHASES), operator_minutes=entry["operator_minutes"],
                usage=metrics.get("model_usage"), interventions=entry["interventions"])


def compare(direct, trial):
    if (trial["controls"] != direct["controls"] or trial["commit"] != direct["commit"]
            or trial["selected"] != direct["selected"]):
        return {"result": "inconclusive", "reason": "unmatched conditions"}
    gained = sorted(set(trial["material"]) - set(direct["material"]))
    lost = sorted(set(direct["material"]) - set(trial["material"]))
    a, b = direct["operator_minutes"], trial["operator_minutes"]
    if any(t is not None and (type(t) not in (int, float) or t < 0) for t in (a, b)):
        raise ValueError("invalid operator time")
    saving = (a - b) / a if a and b is not None else None
    outcome = ("met" if gained or (saving is not None and saving >= .25)
               else "inconclusive" if saving is None else "not_met")
    return {"result": outcome, "added_effects": gained, "lost_effects": lost, "time_saved_fraction": saving}


def evaluate(path):
    trials, runs, instances, workspaces = {}, set(), set(), set()
    data = read(path)
    samples = defaultdict(list)
    for entry in data:
        key = tuple(entry[k] for k in ("application", "version", "repetition", "method"))
        if key in trials or entry["method"] not in METHODS:
            raise ValueError("invalid or duplicate trial")
        trials[key] = trial = dict(entry)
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
    return {"trials": list(trials.values()), "claim_reproduction": [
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
