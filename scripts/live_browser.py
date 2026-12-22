"""Independent browser evidence. Automatic probes never receive engine credit."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from live_browser_probe import origin
from live_contract import public_url, url_allowed
from live_replay import replay


def browser_pass(data, host, *, cancelled=lambda: False):
    from live_bundle import load_records
    if data["engine"] == "direct" or data["mode"] == "verify" and not data.get("cases"):
        return None
    if Path(data["output"]).exists():
        raise ValueError("this live run is already published")
    bundle = load_records(data, host.state)
    closed = all(row["status"] == "completed" and row["cleanup"] == "complete" for row in bundle["receipts"])
    prior = {r["script"]: r for r in bundle["replays"].values()}
    probe = Path(__file__).with_name("live_browser_probe.py").read_bytes()
    checks = []
    counts = dict(reproduced=0, unresolved=0, skipped=0)
    for i, endpoint in enumerate(data["endpoints"]):
        if cancelled():
            raise InterruptedError("browser verification cancelled")
        url = public_url(endpoint["url"])
        if not url_allowed(data["scope"], url):
            raise ValueError("browser endpoint outside declared scope")
        row = dict(url=url, outcome="skipped")
        if not closed:
            row["observation"] = "Engine execution or cleanup did not complete."
        elif urlsplit(url).scheme not in {"http", "https"}:
            row["observation"] = "No web protocol on this endpoint."
        else:
            name = f"helpers/browser/search-{i}.py"
            # Bind the full route without exposing its query or fragment in the archived helper.
            url_hash = hashlib.sha256(endpoint["url"].encode()).hexdigest()
            source = probe + f"\nmain({i}, {url_hash!r})\n".encode()
            receipt = prior.get(name) or replay(data, host, name, builtin=source, cancelled=cancelled)
            if cancelled():
                raise InterruptedError("browser verification cancelled")
            if receipt["script_sha256"] != hashlib.sha256(source).hexdigest():
                raise ValueError("browser replay differs from the built-in program")
            result = receipt["result"]
            row.update(replay=receipt["id"], outcome="unresolved", observation=result["observation"])
            if result["outcome"] == "reproduced" and not receipt["exit_code"] and not receipt["limitation"]:
                if not result["response_urls"] or any(origin(u) != origin(url) for u in result["response_urls"]):
                    raise ValueError("browser replay does not match the endpoint origin")
                evidence = json.loads(result["observation"])
                if (evidence["method"] != "browser" or evidence["fresh_session"] is not True
                        or evidence["browser_marker"] is not True or not evidence["control"] or not evidence["observed"]):
                    raise ValueError("browser pass requires a measured marker and control")
                row.update(outcome="reproduced", control=evidence["control"], observation=evidence["observed"])
        checks.append(row)
        counts[row["outcome"]] += 1
    return {"run": data["run"], "counts": counts, "checks": checks}


def summary(report):
    counts = report["counts"]
    return ("[Independent browser pass](browser-pass.json) — "
            f"{counts['reproduced']} reproduced, {counts['unresolved']} unresolved, {counts['skipped']} skipped.")
