"""Reproduce the pinned ARTEX sandbox race offline with an in-memory Docker transport."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


def main(archive):
    here = Path(__file__).resolve().parent
    lock = json.loads((here.parents[1] / "images.lock.json").read_text())
    pin = lock["artex-runner"]
    with archive.open("rb") as source, tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        if (pin["revision"] != lock["artex"]["revision"]
                or hashlib.file_digest(source, "sha256").hexdigest() != lock["artex"]["source_sha256"]):
            raise SystemExit("ARTEX source does not match the pinned runner revision and archive.")
        source.seek(0)
        package = Path("ARTEX-" + pin["revision"]) / "sandbox"
        with tarfile.open(fileobj=source, mode="r:gz") as bundle:
            for entry in bundle:
                path = Path(entry.name)
                if (path.parent == package and entry.isfile() and path.suffix == ".go"
                        and not path.name.endswith("_test.go")):
                    (root / path.name).write_bytes(bundle.extractfile(entry).read())
        test = here / "cold_start_test.go"
        (root / test.name).write_bytes(test.read_bytes())
        print(f"ARTEX {pin['version']} {pin['revision']} (verified), fake Docker transport", flush=True)
        env = dict(os.environ, GO111MODULE="off", GOPROXY="off", GOWORK="off", GOFLAGS="",
                   GOTOOLCHAIN="local", GOCACHE=str(root / "cache"), TMPDIR=str(root))
        return subprocess.run(["go", "test", "-race", "-v", "-count=1", "-timeout=30s", "."],
                              cwd=root, env=env).returncode


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 reproduce.py /path/to/ARTEX-source.tar.gz")
    sys.exit(main(Path(sys.argv[1])))
