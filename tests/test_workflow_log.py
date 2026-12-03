"""Exercise the real FIFO, lifecycle hooks and uploader without contacting AWS."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "scripts/workflow-log-service.py"
HOOK = ROOT / "assets/omp-workflow-log.mjs"
spec = importlib.util.spec_from_file_location("log_service", SERVICE)
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)


def wait_for(check):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        if check():
            return
        time.sleep(.025)
    raise AssertionError("timed out waiting for " + repr(check))


class HostDelivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.fifo = self.base / "events"
        self.spool = self.base / "spool"
        self.dest = self.base / "destination"
        self.dest.write_text("s3://fixture-bucket/audit")
        self.aws = self.base / "aws"
        self.aws.write_text('''#!/usr/bin/python3
import argparse, base64, hashlib, json, os, sys, time
from pathlib import Path
base = Path(__file__).parent
args = sys.argv[1:]
assert "HOME" not in os.environ and os.environ["AWS_CONFIG_FILE"] == "/etc/vulnops/aws-config"
assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == "/etc/vulnops/aws-credentials"
assert "AWS_ENDPOINT_URL" not in os.environ and os.getcwd() == "/"
if args[1] == "get-object-lock-configuration":
    print(json.dumps({"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":1}}}}))
    exit()
if args[1] == "list-objects-v2":
    key = args[args.index("--prefix")+1]
    assert key.endswith("/session.jsonl") and "--no-paginate" in args and args[args.index("--max-keys")+1] == "1"
    print(json.dumps({"Contents":[{"Key":key}] if (base / key).is_file() else []}))
    exit()
key = args[args.index("--key")+1]
obj = base / key
if args[1] == "head-object":
    print(json.dumps({"ChecksumSHA256":base64.b64encode(hashlib.sha256(obj.read_bytes()).digest()).decode()}))
    exit()
assert args[1] == "put-object" and args[args.index("--if-none-match")+1] == "*"
if (base/"unavailable").exists():
    exit(1)
obj.parent.mkdir(parents=True,exist_ok=True)
try:
    f=obj.open("xb")
except FileExistsError:
    print("(PreconditionFailed)",file=sys.stderr)
    exit(1)
with f:
    f.write(Path(args[args.index("--body")+1]).read_bytes())
if (base/"lose-response").exists():
    (base/"lose-response").unlink()
    exit(1)
''')
        self.aws.chmod(0o755)
        self.owner = subprocess.Popen(["sleep", "120"])
        self.addCleanup(self.stop_process, self.owner)
        self.capture = f"audit-20261201T000000Z-{self.owner.pid}-42"
        self.objects = self.base / "audit" / self.capture
        self.env = {**os.environ, "VULNOPS_LOG_FIFO": str(self.base / "untrusted-events"), "VULNOPS_LOG_SESSION": self.capture,
                    "VULNOPS_LOG_S3_URI": "s3://untrusted-destination", "AWS_CONFIG_FILE": str(self.base / "evil"),
                    "AWS_ENDPOINT_URL": "http://127.0.0.1:9"}
        (self.base / "evil").write_text("[default]\ncredential_process = touch " + str(self.base / "executed"))
        self.collector = None

    @staticmethod
    def stop_process(p):
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)

    def start(self, *, disk_fault=False):
        command = [sys.executable, "-I", SERVICE]
        if disk_fault:
            command = [sys.executable, "-I", "-c", """
import errno, runpy, sys
from pathlib import Path
service = runpy.run_path(sys.argv.pop(1))
original = service['append']
def append(path, record):
    if (path.parent.parent/'disk-full').exists():
        raise OSError(errno.ENOSPC, 'fixture disk full')
    original(path, record)
service['collect'].__globals__['append'] = append
service['main']()
""", SERVICE]
        self.collector = subprocess.Popen([*command, "serve", "--fifo", self.fifo,
            "--spool", self.spool, "--aws", self.aws, "--destination", self.dest], env=self.env,
            stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_process, self.collector)
        def ready():
            try:
                fd = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
                os.close(fd)
                return True
            except OSError:
                return False
        wait_for(ready)

    def hooks(self):
        program = """
import hook from HOOK;
for (const kind of ['main','sub','sub']) {
 const events = new Map(), ctx={agent:{kind}};
 hook({on:(k,f)=>events.set(k,f)}, FIFO);
 for (const k of ['session_start','turn_start','tool_call','tool_execution_end','turn_end','session_shutdown'])
   events.get(k)({toolName:'bash',input:{command:'fixture-private-value'},turnIndex:1,
     message:{role:'assistant',content:'fixture-private-value',usage:{input:12}}},ctx);
}
""".replace("HOOK", json.dumps(HOOK.as_uri())).replace("FIFO", json.dumps(str(self.fifo)))
        subprocess.run(["node", "--input-type=module", "-e", program], check=True, env=self.env,
                       stderr=subprocess.DEVNULL, timeout=2)

    def finish(self, crash=False):
        if not crash:
            subprocess.run([sys.executable, "-IS", "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); import workflow_log as w; "
                "w.FIFO=sys.argv[2]; w.emit('launcher_exit',exit_code=130)",
                ROOT / "scripts", self.fifo], env=self.env, check=True)
        self.stop_process(self.owner)
        wait_for(lambda: (self.objects / "session.jsonl").exists())
        return [json.loads(line) for line in (self.objects / "session.jsonl").read_bytes().splitlines()]

    def test_live_delivery_concurrent_sessions_and_shutdown(self):
        self.start()
        self.hooks()
        wait_for(lambda: len(list((self.objects / "events").glob("*.json"))) == 18)
        self.assertFalse((self.objects / "session.jsonl").exists())
        rows = self.finish()
        self.assertEqual(rows[-1]["exit_code"], 130)
        self.assertEqual(len({r["session"] for r in rows if r["event"] == "session_shutdown"}), 3)
        self.assertEqual([r["role"] for r in rows if r["event"] == "session_start"], ["controller", "worker", "worker"])
        self.assertEqual({json.dumps(r, sort_keys=True) for r in rows},
                         {json.dumps(json.loads(f.read_bytes()), sort_keys=True) for f in (self.objects/"events").iterdir()})
        self.assertNotIn("fixture-private-value", repr(rows))
        self.assertFalse((self.base / "executed").exists())

    def test_outage_restart_interrupted_launcher_and_ambiguous_put(self):
        (self.base/"unavailable").touch()
        self.start()
        self.hooks()
        path = self.spool / (self.capture+".open")
        wait_for(lambda: path.exists() and len(path.read_bytes().splitlines()) == 18)
        self.collector.kill()
        self.collector.wait(timeout=3)
        self.stop_process(self.owner)
        (self.base/"unavailable").unlink()
        (self.base/"lose-response").touch()
        self.start()
        rows = self.finish(crash=True)
        self.assertEqual(rows[-1]["event"], "launcher_interrupted")
        self.assertEqual(len(list((self.objects/"events").iterdir())), len(rows))

    def test_parent_records_worker_failure_before_worker_session_starts(self):
        self.start()
        program = """
import hook from HOOK;
const handlers = new Map(), ctx = {agent:{kind:"main"}};
let lifecycle;
hook({on:(k,f)=>handlers.set(k,f), events:{on:(k,f)=>{lifecycle=f;return ()=>{lifecycle=null}}}}, FIFO);
handlers.get("session_start")({},ctx);
handlers.get("tool_call")({toolName:"task",toolCallId:"dispatch",input:{tasks:[{}]}},ctx);
lifecycle({parentToolCallId:"dispatch",index:0,id:"private worker name",status:"failed"});
handlers.get("session_shutdown")({},ctx);
if (lifecycle) throw Error("stale worker subscription");
""".replace("HOOK", json.dumps(HOOK.as_uri())).replace("FIFO", json.dumps(str(self.fifo)))
        subprocess.run(["node", "--input-type=module", "-e", program], check=True, env=self.env)
        rows = self.finish()
        call, = (r for r in rows if r["event"] == "tool_call")
        failed, = (r for r in rows if r["event"] == "worker_lifecycle")
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["call"], call["call"])
        self.assertNotIn("private worker name", repr(rows))

    def test_launcher_python_ignores_agent_home_startup_files(self):
        env = {k:v for k,v in os.environ.items() if not k.startswith("PYTHON")}
        env.update(HOME=str(self.base), VULNOPSV3_ROOT=str(ROOT), VULNOPS_LOG_SESSION="")
        python = shutil.which("python3", path="/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        site = Path(subprocess.check_output([python, "-S", "-c", "import site; print(site.getusersitepackages())"],
                                            env=env, text=True).strip())
        site.mkdir(parents=True)
        marker = self.base / "python-startup"
        (site / "fixture.pth").write_text(f"import pathlib; pathlib.Path({str(marker)!r}).touch()\n")
        subprocess.run([python, "-c", "pass"], env=env, check=True)
        self.assertTrue(marker.exists())
        marker.unlink()
        subprocess.run(["bash", "-c",'source "$VULNOPSV3_ROOT/scripts/harness-lib.sh"; harness_log_launcher launcher_exit 0'],
                       env=env, check=True)
        self.assertFalse(marker.exists())

    def test_disk_full_preserves_workflow_progress_and_records_known_loss(self):
        (self.base/"disk-full").touch()
        self.start(disk_fault=True)
        self.hooks()
        (self.base/"disk-full").unlink()
        rows = self.finish()
        lost = sum(row.get("missed", 0) for row in rows)
        self.assertGreater(lost, 0)
        self.assertEqual(lost + sum(r["role"] in {"worker","controller"} for r in rows), 18)

    def test_fifo_backpressure_and_untrusted_paths(self):
        os.mkfifo(self.fifo)
        fd = os.open(self.fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            with self.assertRaises(BlockingIOError):
                while True:
                    os.write(fd,b"x"*512)
            self.hooks()
        finally:
            os.close(fd)
        self.fifo.unlink()
        sentinel = self.base/"sentinel"
        sentinel.write_text("intact")
        self.fifo.symlink_to(sentinel)
        self.hooks()
        self.assertEqual(sentinel.read_text(),"intact")
        self.assertFalse((self.base/"executed").exists())
        row = dict(capture=self.capture,session=str(uuid.uuid4()),seq=1,event="tool_call",
                   role="worker",time=1,tool="bash",command="private")
        with self.assertRaises(ValueError):
            service.decode(json.dumps(row).encode())

    def test_busy_fifo_late_records_and_reused_producer_sequence(self):
        (self.base/"unavailable").touch()
        self.start()
        fd = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        row = dict(capture=self.capture, session=str(uuid.uuid4()), seq=1, role="worker",
                   event="session_start", time=1)
        def send(**updates):
            os.write(fd, service.canonical({**row, **updates}))
        send(event="launcher_start", role="harness")
        send()
        send(event="session_shutdown")
        active = f"audit-20261201T000000Z-{os.getpid()}-8"
        stop = threading.Event()
        def keep_busy():
            while not stop.wait(.04):
                send(capture=active)
        traffic = threading.Thread(target=keep_busy)
        traffic.start()
        try:
            self.stop_process(self.owner)
            closed = self.spool / (self.capture + ".closed")
            wait_for(closed.exists)
            expected = closed.read_bytes()
            send(time=9)
            send(capture=active, time=321)
            wait_for(lambda: b'"time":321' in (self.spool / (active + ".open")).read_bytes())
            self.assertEqual(closed.read_bytes(), expected)
            self.assertFalse(closed.with_suffix(".open").exists())
        finally:
            stop.set()
            traffic.join()
        (self.base/"unavailable").unlink()
        wait_for(lambda: (self.objects / "session.jsonl").exists())
        self.assertEqual((self.objects / "session.jsonl").read_bytes(), expected)
        self.assertEqual(len(list((self.objects/"events").glob("*.json"))), 4)
        wait_for(lambda: not closed.exists())
        send(event="launcher_start", role="harness", time=122)
        send(event="launcher_exit", role="harness", exit_code=5, time=123)
        send(capture=active, time=432)
        wait_for(lambda: b'"time":432' in (self.spool / (active + ".open")).read_bytes())
        wait_for(lambda: any(self.spool.glob(self.capture + ".*.conflict")))
        self.assertEqual(len(list((self.objects/"events").glob("*.json"))), 4)
        self.assertEqual((self.objects / "session.jsonl").read_bytes(), expected)
