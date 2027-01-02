"""Repeat native replay and publication after claim review. No ARTEX task or new discovery."""
import importlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys

from campaign import BASE, LAB, idle, require, utc
from compare import audit_files, checked_review, seconds
from reconcile import read
from workflow import replay_one, stamp


def private_copy(area, source, target):
    """Expose fresh outputs at the original absolute paths only in this process's private mount namespace."""
    for path in (source, target):
        require(path.is_dir() and path.resolve() == path and path.is_relative_to(area)
                and path.stat().st_uid == 0 and not path.stat().st_mode & 0o077, "Unsafe benchmark directory.")
    require(subprocess.check_output(["findmnt", "-n", "-o", "PROPAGATION", "-T", str(target)],
                                    text=True).strip() == "private", "Shared filesystem.")
    subprocess.run(["mount", "--bind", str(source), str(target)], check=True)
    require(source.samefile(target), "Failed to isolate outputs.")


def rerun(area, review):
    proof, db, module = audit_files(area)
    require(review["proof_sha256"] == db["proof_sha256"], "Review drift.")
    decisions, _ = checked_review(proof, module, review["decisions"])
    require(all(set(ids) <= set(decisions.get(key, [])) for key, ids in proof["workflow"]["accepted"].items()),
            "Resolve a disputed original publication before rerunning.")
    src = BASE if proof["arm"] == "installed" else area.parent / "candidate"
    sys.path.insert(0, str(src / "scripts"))
    h = importlib.import_module("live_host")
    sup = importlib.import_module("live_supervisor")
    lc = importlib.import_module("live_contract")
    load_records = importlib.import_module("live_bundle").load_records
    finish = runpy.run_path(str(src / "scripts/live-assessment.py"))["finish"]
    h.ROOT = BASE
    work = area / "work/live-assessment" / area.name
    state = area / "private"
    data = read(work / "input.json")
    host = h.Host(state, state / "env")
    bridge = os.environ["ARTEX_TRAINING_BRIDGE_CIDR"]
    require(data["workspace"] == str(work / "probes") and data["run"] == area.name and data["cases"] == []
            and not any(host.values.get(k) for k in h.GATEWAY_KEYS), "Unexpected replay scope.")
    with sup.ownership(data, state):
        idle(h, area.parent)
        (receipt,), rows = sup.private_records(data, state)
        require(lc.digest(receipt) == proof["receipt_sha256"] and lc.digest(rows) == proof["observations_sha256"],
                "Review applies to different records.")
        net, = json.loads(h.command(["docker", "network", "inspect", h.NETWORK]).stdout)
        require(net["IPAM"]["Config"][0]["Subnet"] == bridge and net["Options"]["com.docker.network.bridge.name"] == h.BRIDGE
                and net["Labels"]["com.vulnops.live"] == "true", "Worker network changed.")
        # Neither the frozen records nor their input hashes can be reissued at a different location.
        # Mount only new, empty output trees plus byte-identical ARTEX receipts. The originals
        # stay visible outside this process, including the independent guard and cleanup journal.
        copy = area / "reviewed-copy"
        copy.mkdir()
        (copy / "records/artex").mkdir(parents=True)
        for file in ("observations.json", "receipt.json"):
            shutil.copyfile(state / "runs" / area.name / "artex" / file, copy / "records/artex" / file)
        private_copy(area, copy / "records", state / "runs" / area.name)
        for name, path in (("probes", work / "probes"), ("scans", area / "scans")):
            (copy / name).mkdir()
            private_copy(area, copy / name, path)
        ids = {r["source_record_sha256"]: r["id"] for r in rows}
        start = utc()
        results, replays = [], {}
        h.private_json(area / "active.json", dict(run=area.name, project=proof["project"]))
        try:
            for key, members in sorted(decisions.items()):
                result, check = replay_one(data, host, module, proof["seed"], key, [ids[m] for m in members], bridge)
                results.append(result)
                replays[key] = check
        finally:
            host.firewall()
        require(not (state / "cleanup-pending.json").exists() and not h.command(["docker", "ps", "-aq", "--filter",
                "label=com.vulnops.live.run=" + area.name]).stdout.strip(), "Reconcile interrupted replay.")
        (area / "active.json").unlink()
        h.private_json(work / "probes/results.json", results)
        bundle = load_records(data, state)
        report = finish(area, area.name, bundle)
        end = utc()
        published = read(report.parent / "results.json")
        metrics = read(report.parent / "metrics.json")
        require(published["publication_status"] == "complete" and published["findings"] == results
                and all(r["id"] in report.read_text() or r["id"].replace("_", "\\_") in report.read_text() for r in results)
                and len(bundle["reviews"]) == len(rows) and metrics["accepted_findings"] == (len(results) or None)
                and metrics["model_usage"] == receipt["usage"] and
                metrics["native_coverage"]["artex"]["diagnostics"] == proof["workflow"]["native_diagnostics"],
                "Reviewed report differs from evidence.")
        idle(h, area.parent)
        h.private_json(area / "reviewed.json", dict(proof_sha256=db["proof_sha256"], review_sha256=lc.digest(review),
                       runner_sha256=stamp(Path(__file__)), report_sha256=stamp(report),
                       result_sha256=stamp(report.parent / "results.json"), metrics_sha256=stamp(report.parent / "metrics.json"),
                       replays=replays, seconds=seconds(start, end), observations=len(rows), published=sorted(decisions)))
        print(area.name, "reviewed publication", len(results), "of", len(rows), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    stage = LAB.parent
    require(not os.geteuid() and not stage.stat().st_uid and not stage.stat().st_mode & 0o022
            and not Path("/proc/self/ns/mnt").samefile("/proc/1/ns/mnt")
            and re.fullmatch(r"20\d{6}T\d{6}Z-[a-f0-9]{12}", sys.argv[1]), "Use a private mount namespace.")
    area = stage / sys.argv[1]
    require(area.resolve() == area and not area.stat().st_uid and not area.stat().st_mode & 0o077
            and not (area / "reviewed.json").exists(), "Invalid or reused area.")
    rerun(area, read(stage / "review.json")[area.name])
