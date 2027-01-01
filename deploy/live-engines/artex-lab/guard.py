"""Contain an abandoned trial without claiming successful grant or profile cleanup."""
import os
from pathlib import Path
import re
import sys
import time


def guard(stage):
    # The installed watchdog checks only its own state. The private watchdog
    # must run in another service and honor the same kernel lock as all trials.
    sys.path.insert(0, str(stage / "baseline/scripts"))
    import live_host as host
    import live_supervisor as sup
    from live_cleanup import pending
    from live_contract import checked_json

    while True:
        try:
            with sup.host_lock(stage, sup.LOCK):
                for journal in stage.glob("20*/private/cleanup-pending.json"):
                    state = journal.parent
                    record = pending(state)
                    if record["run"] != state.parent.name or record["engine"] != "artex":
                        raise RuntimeError("Unknown private operation.")
                    if any((host.STATE / f).exists() for f in ("current-run.json", "cleanup-pending.json", "strix-active.json")):
                        raise RuntimeError("Installed harness needs operator recovery.")
                    host.close_firewall()
                    project = checked_json(state / "compose.json")["name"]
                    if not re.fullmatch("vnlphase2[a-f0-9]{10}", project):
                        raise RuntimeError("Unexpected trial project.")
                    host.PROJECT = project
                    host.Host(state, state / "env").cleanup("artex")
                    # Keep the journal and the private records for reconciliation.
                    raise RuntimeError("Abandoned project stopped. Inspect the remaining private journal.")
                if (stage / "finished").is_file():
                    return
        except sup.OwnerBusy:
            pass
        time.sleep(5)


if __name__ == "__main__":
    stage = Path(__file__).resolve().parent
    if os.geteuid() or stage.stat().st_uid or stage.stat().st_mode & 0o022:
        raise RuntimeError("Use a private root-owned stage.")
    guard(stage)
