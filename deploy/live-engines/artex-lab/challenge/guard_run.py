"""Independent firewall guard for both generations of the live supervisor."""
import json
import os
import re
import sys
import time

from campaign import LAB, require


def watch(stage):
    sys.path.insert(0, str(stage / "candidate/scripts"))
    import live_host as h
    import live_supervisor as sup

    while True:
        try:
            with sup.host_lock(stage, sup.LOCK):
                for marker in stage.glob("20*/active.json"):
                    # An active trial holds this lock. The old supervisor does not journal.
                    h.close_firewall()
                    record = json.loads(marker.read_text())
                    project = record["project"]
                    require(record["run"] == marker.parent.name and re.fullmatch("vnlmatch[a-f0-9]{10}", project),
                            "Unexpected abandoned trial.")
                    state = marker.parent / "private"
                    if (state / "compose.json").exists():
                        require(json.loads((state / "compose.json").read_text())["name"] == project, "Foreign project.")
                        h.PROJECT = project
                        h.Host(state, state / "env").cleanup("artex")
                    raise RuntimeError("Abandoned project contained. Reconcile before continuing.")
                if (stage / "finished").is_file():
                    return
        except sup.OwnerBusy:
            pass
        time.sleep(5)


if __name__ == "__main__":
    stage = LAB.parent
    require(not os.geteuid() and not stage.stat().st_uid and not stage.stat().st_mode & 0o022, "Private stage required.")
    watch(stage)
