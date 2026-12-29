// Exercise the same native dispatch used by the built-in Bash tool, with a local fixture service.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { installLiveVerification } from "../.omp/guards/live-verification.mjs";
import { literalArgv } from "../.omp/guards/advantage-native.mjs";

const root = process.argv[2];
const hooks = new Map();
let selected;
let submitted;
let report;
let input;
const pi = {
  on(event, handler) { hooks.set(event, handler); },
  registerCommand(name, command) { assert.ok(["verify-live", "scan-live"].includes(name)); if (name === "verify-live") selected = command; },
  async sendUserMessage(prompt) { submitted = prompt; },
  async exec(command, argv, options) {
    let result;
    try {
      // OMP's pi.exec cancels descendants. Node execFile's own timeout kills only
      // the direct child, so use Linux timeout's process group for the fixture.
      const {timeout, ...spawnOptions} = options;
      result = timeout > 0
        ? await promisify(execFile)("timeout", ["-s", "KILL", String(timeout / 1000), command, ...argv], spawnOptions)
        : await promisify(execFile)(command, argv, spawnOptions);
    } catch (error) {
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
    if (argv.includes("prepare")) input = JSON.parse(result.stdout);
    if (argv.includes("finish")) report = result.stdout.trim();
    return { ...result, code: 0 };
  },
};
const notices = [];
const ctx = {agent: {id: "fixture-session", kind: "main"}, cwd: root,
  ui: {notify: (text, level) => notices.push({text, level})}};
ctx.invokeTool = async (params, {signal}) => {
  const result = await pi.exec("/bin/bash", ["-c", params.command], {cwd: params.cwd, signal});
  return {content: [{type: "text", text: result.stdout + result.stderr}], isError: result.code !== 0};
};
const dispatch = installLiveVerification(pi, () => ({busy: false}), literalArgv);
const shell = (command) => dispatch({command}, undefined, ctx);
assert.equal(await shell("true"), undefined);

let created = false;
const traffic = [];
const controls = new Set();
const linkedCases = ["audit:F-001", "advantage:AF-001"];
const callback = createServer((_req, res) => res.end("different service"));
await new Promise((resolve, reject) => callback.once("error", reject).listen(0, "127.0.0.1", resolve));
const callbackUrl = "http://127.0.0.1:" + callback.address().port + "/another-service";
const server = createServer(async (req, res) => {
  const role = req.headers["x-test-role"];
  const replay = req.headers["x-lab-replay"];
  traffic.push([req.method, req.url, role]);
  if (req.url === "/api/order/moved") {
    res.writeHead(302, {Location: callbackUrl}).end();
  } else if (role === "owner" && req.method === "POST") {
    created = true;
    res.writeHead(201).end();
  } else if (created && role === "peer" && req.method === "GET") {
    if (controls.delete(replay)) {
      const observedUrl = "http://127.0.0.1:" + server.address().port + req.url;
      const measured = ["peer", "owner", "order exists", "order ACL", "read", "synthetic-owned-order"];
      const event = {
        run: input.run, assignment: input.run, replay, fresh_session: true, cases: linkedCases, url: observedUrl,
        actor: "peer", authority: "owner", event: "requests an order", session: "test-peer",
        identity: {session: "test-peer", authority: "owner", url: observedUrl},
        state: "order exists", control_session: "anonymous", method: "http", control: "403",
        observed: "synthetic-owned-order", state_changes: [], impact: "other",
        measurements: linkedCases.flatMap(key => measured.map((value, i) => ({case: key, requirement: "R" + (i + 1), value}))),
      };
      const dir = path.join(input.workspace, "../authority/runs", input.run, "witness");
      await writeFile(path.join(dir, replay + ".json"), JSON.stringify(event), {mode: 0o600, flag: "wx"});
    }
    res.end("synthetic-owned-order");
  } else {
    if (/^RP-[a-f0-9]{16}$/.test(replay) && !role && req.url === "/api/order") controls.add(replay);
    res.writeHead(403).end();
  }
});
await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
const hostDir = await mkdtemp(path.join(os.tmpdir(), "live host's files-"));
try {
  process.env.VULNOPS_LINUX_AGENT_EGRESS = "policy_only";
  process.env.VULNOPS_LIVE_HOST_HOME = hostDir;
  const url = "http://127.0.0.1:" + server.address().port + "/api/order";
  await writeFile(path.join(root, "context/target.json"), JSON.stringify({endpoints: [{url, repo: "shop"}]}));
  await selected.handler("--check --engine strix", ctx);
  assert.equal(notices.at(-1).level, "error");
  assert.deepEqual(traffic, []);
  await selected.handler("--check", ctx);
  assert.equal(submitted, undefined, "a status check must never start a model turn");
  assert.equal(input, undefined);
  assert.match(notices.at(-1).text, /Endpoint 1 HTTP 403/);
  assert.equal(notices.at(-1).level, "warning");
  assert.deepEqual(traffic.splice(0), [["GET", "/api/order", undefined]]);
  const start = hooks.get("before_agent_start");
  for (const prompt of ["verify-live --blind", "scan-live --blind --blind", "scan-live --from-audit", "verify-live --from-audit --from-audit", "verify-live --from-audit=false"]) {
    const invalid = await start({prompt, systemPrompt: []}, ctx);
    assert.match(invalid.systemPrompt.at(-1), /invalid or duplicate/);
  }
  const exec = pi.exec;
  pi.exec = async (_, args) => {
    assert.deepEqual(args.slice(1), ["prepare", "--from-audit", "--engine", "strix"]);
    return {code: 0, stdout: JSON.stringify({case_count: 0, output: root})};
  };
  await selected.handler("--from-audit --engine strix", ctx);
  const empty = await start({prompt: submitted, systemPrompt: []}, ctx);
  assert.match(empty.systemPrompt.at(-1), /zero eligible cases/);
  pi.exec = async (_, args) => {
    assert.deepEqual(args.slice(1), ["prepare", "--blind", "--engine", "artex"]);
    return {code: 1, stderr: "checked blind command"};
  };
  const blind = await start({prompt: "scan-live --blind --engine artex", systemPrompt: []}, ctx);
  assert.match(blind.systemPrompt.at(-1), /checked blind command/);
  pi.exec = exec;
  await selected.handler("--case audit:F-001", ctx);
  const focused = await hooks.get("before_agent_start")({prompt: submitted, systemPrompt: []}, ctx);
  assert.equal(input?.case_count, 1, focused.systemPrompt.at(-1));
  assert.equal(input.scoped, undefined);
  await hooks.get("agent_end")();
  await selected.handler("", ctx);
  const policy = await hooks.get("before_agent_start")({prompt: submitted, systemPrompt: ["audit"]}, ctx);
  assert.ok(input?.case_count > 0, policy.systemPrompt.at(-1));
  const checkWrite = file => hooks.get("tool_call")({toolName: "write", input: {path: file}}, ctx);
  assert.equal(checkWrite(path.join(hostDir, "helper")).block, true);
  assert.equal(checkWrite(path.join(input.workspace, "helper")), undefined);
  await symlink(path.join(root, "target"), path.join(input.workspace, "alias dir"));
  assert.equal(checkWrite(path.join(input.workspace, "alias\u00a0dir", "helper")).block, true);
  const filesystem = await shell('set -e\nprintf ok > "$HOME/host-fixture"\n'
    + '! touch "' + root + '/.harness/probe-must-not-write"\n');
  assert.equal(filesystem.isError, false);
  await assert.rejects(readFile(path.join(hostDir, "host-fixture")), {code: "ENOENT"});
  await assert.rejects(readFile(path.join(root, ".harness/probe-must-not-write")), {code: "ENOENT"});
  assert.equal(await dispatch({command: "true"}, undefined, {agent: {id: "peer", kind: "sub"}}), undefined);
  const code = [
    "import sys", "from urllib.request import Request, urlopen",
    'req = Request(sys.argv[1], headers={"X-Test-Role": "peer"})',
    'with urlopen(req) as response:', '    assert response.read() == b"synthetic-owned-order"',
    '    print(response.geturl())',
  ].join("\n");
  const measured = await shell("set -eu\nmkdir -p helpers\ncat > helpers/check.py <<'PY'\n"
    + code + "\nPY\n" + "curl -fsS -X POST -H 'X-Test-Role: owner' '" + url + "'\npython3 helpers/check.py '" + url + "'");
  const observed = measured.content[0].text.trim();
  assert.equal(observed, url);
  const headers = await shell("echo 'Set-Cookie: private-fixture-session'");
  assert.match(headers.content[0].text, /Set-Cookie: <redacted>/);
  assert.deepEqual(traffic, [["POST", "/api/order", "owner"], ["GET", "/api/order", "peer"]]);
  const source = path.join(root, "target/shop");
  const original = path.join(input.sources[0], "report/security-report.md");
  await shell("! touch '" + source + "/write-attempt' && ! echo changed >> '" + original + "'");
  const rows = [{cases: ["audit:F-001", "advantage:AF-001"], endpoints: [url], response_urls: [observed], attack_path: "Owner creates, peer reads.",
    observation: "The peer read the owner's fixture.", outcome: "reproduced", scripts: ["helpers/check.py"]},
    {cases: ["sast:open"], endpoints: [], response_urls: [], attack_path: "Map the case to a service.", observation: "Missing service mapping.",
    outcome: "unresolved", scripts: []}];
  const redirect = await shell("curl -fsSL -o /dev/null -w '%{url_effective}' '" + url + "/moved'");
  const effective = redirect.content[0].text.trim();
  assert.equal(effective, callbackUrl);
  const results = path.join(input.workspace, "results.json");
  await writeFile(results, JSON.stringify([{...rows[0], response_urls: [effective]}, rows[1]]));
  const rejected = await shell("live-finish");
  assert.equal(rejected.isError, true);
  assert.match(rejected.content[0].text, /endpoints credited/);
  // The live shell must also reach the host network when the ordinary agent shell is offline.
  process.env.VULNOPS_LINUX_AGENT_EGRESS = "enforced";
  const lab = await shell("curl -fsS '" + effective + "'");
  assert.equal(lab.content[0].text.trim(), "different service");
  const timed = await dispatch({command: "(sleep 0.5; touch timed-out) & wait", timeout: 0.1}, undefined, ctx);
  assert.equal(timed.isError, false);
  await readFile(path.join(input.workspace, "timed-out"));
  const planPath = path.join(input.workspace, "investigation-plan.json");
  const plan = JSON.parse(await readFile(planPath, "utf8"));
  const values = {access: "peer", identity: "owner", state: "order exists", boundary: "order ACL",
    capability: "read", consequence: "synthetic-owned-order"};
  for (const inv of plan.investigations) {
    inv.environment = "http";
    if (linkedCases.includes(inv.case)) inv.paths = [{id:"read", sources:["case/attack_summary"],
      actor:"peer", authority:"owner", event:"requests an order", requires:[]}];
    inv.environment_reason = "An authenticated server-side read returns the fixture.";
    for (const req of inv.requirements) req.expected = values[req.property];
  }
  await writeFile(planPath, JSON.stringify(plan));
  const evidence = {method:"http", fresh_session:true, control:"403", observed:"synthetic-owned-order",
    session:"test-peer", path:"read",
    impact:"other", state_changes:[], checks:plan.investigations.filter(inv => rows[0].cases.includes(inv.case)).flatMap(
      inv => inv.requirements.map(q => ({case:inv.case, requirement:q.id, value:q.expected, evidence:"owner then peer response"})))};
  await writeFile(path.join(input.workspace, "helpers/check.py"), [
    "import json, os", "from urllib.request import Request, urlopen", "from urllib.error import HTTPError",
    'headers = {"X-Lab-Replay":os.environ["VULNOPS_REPLAY_ID"]}',
    'try: urlopen(Request(' + JSON.stringify(url) + ', headers=headers))',
    'except HTTPError as error: assert error.code == 403',
    'else: raise AssertionError("control accepted")',
    'req = Request(' + JSON.stringify(url) + ', headers={**headers, "X-Test-Role":"peer"})',
    'with urlopen(req) as response:',
    '    assert response.read() == b"synthetic-owned-order"',
    '    urls = [response.geturl(), urlopen(' + JSON.stringify(url + "/moved") + ').geturl()]',
    "print(json.dumps(dict(outcome='reproduced',response_urls=urls,observation=" + JSON.stringify(JSON.stringify(evidence)) + ")))",
  ].join("\n"));
  const check = await shell("live-replay helpers/check.py");
  assert.equal(check.isError, false, check.content[0].text);
  const receipt = JSON.parse(check.content[0].text);
  assert.equal(receipt.limitation, "");
  assert.equal(receipt.witness.event, "requests an order");
  const discovered = {...rows[0], response_urls: [observed, effective], replays:[receipt.id],
    assessment:{severity:"high", effect:"other", chain:false, reason:"Peer read", replay:receipt.id}};
  Object.assign(rows[1], {disposition:"environment_blocked", next_step:"Provide the missing service."});
  delete discovered.endpoints;
  await writeFile(results, JSON.stringify([discovered, rows[1]]));
  const unrelated = await shell("live-finish");
  assert.equal(unrelated.isError, true);
  assert.match(unrelated.content[0].text, /independently observed service/);
  discovered.response_urls = [observed];
  await writeFile(results, JSON.stringify([discovered, rows[1]]));
  const completed = await shell("live-finish");
  assert.equal(completed.isError, false, completed.content[0].text);
  const published = await readFile(report, "utf8");
  assert.match(published, /helpers\/check.py/);
  assert.ok(published.includes(observed));
  assert.ok(receipt.result.response_urls.includes(effective));
  assert.equal(await shell("true"), undefined);
} finally {
  await rm(hostDir, {recursive: true, force: true});
  await Promise.all([server, callback].map(listener => new Promise(resolve => listener.close(resolve))));
}
