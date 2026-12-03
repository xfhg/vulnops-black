// Only the main session that received the operator's request can use its host shell.
import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";

const plainRequest = /^verify the environment[- ]dependent findings[.!]?$/i;

function inside(directory, file) {
  return file === directory || file.startsWith(directory + path.sep);
}

// Native editors run outside the probe's mounts. For special OMP path syntax or a symlink,
// Bash can perform the same operation with the kernel enforcing the read-only mounts.
function editorCanWrite(raw, cwd, run) {
  if (typeof raw !== "string" || !raw || /^[@~]|[:#\\[\]\x00-\x1f]/.test(raw) || raw.split("/").includes("..")) return false;
  const file = path.resolve(cwd, raw.replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " "));
  if (run.sources.some(source => inside(source, file)) || (inside(run.root, file) && !inside(run.workspace, file))) return false;
  for (let part = file; part !== path.dirname(part); part = path.dirname(part)) {
    try {
      if (lstatSync(part).isSymbolicLink()) return false;
    } catch (error) {
      if (error.code !== "ENOENT") return false;
    }
  }
  return true;
}

function toolResult(result) {
  return {
    content: [{ type: "text", text: [result.stdout, result.stderr].filter(Boolean).join("\n") || "(no output)" }],
    isError: result.code !== 0,
    details: { exitCode: result.code },
  };
}

export function installLiveVerification(pi, sessionState, parseArgs) {
  let active;
  pi.registerCommand("verify-live", {
    description: "Verify environment-dependent findings against context/target.json. Optional arguments: audit directory, Advantage directory.",
    handler: async (args) => pi.sendUserMessage(("verify-live " + args).trim()),
  });

  pi.on("before_agent_start", async (event, ctx) => {
    if (ctx.agent.kind !== "main") return;
    const prompt = event.prompt.trim();
    const named = /^verify-live(?:\s|$)/.test(prompt);
    if (!named && !plainRequest.test(prompt)) {
      active = undefined;
      return;
    }
    const root = path.resolve(process.env.VULNOPSV3_ROOT ?? ctx.cwd);
    const guidance = (text) => ({ systemPrompt: [...event.systemPrompt, text] });
    active = undefined;
    try {
      if (process.platform !== "linux") throw new Error("live verification requires the Linux auditor host");
      const { busy, baseline } = sessionState(ctx);
      if (busy) throw new Error("finish or stop the active Advantage execution first");
      const args = named ? parseArgs(prompt)?.slice(1) : [];
      if (!args || args.length > 2) throw new Error("usage: /verify-live [audit-directory [advantage-directory]]");
      if (!args.length && baseline) args.push(baseline);
      const procedure = readFileSync(path.join(root, ".omp/main/vulnops-live-verification.md"), "utf8");
      const script = path.join(root, "scripts/live-verification.py");
      const prepared = await pi.exec("python3", [script, "prepare", ...args], { cwd: root });
      if (prepared.code !== 0) throw new Error(prepared.stderr.trim() || "live intake failed");
      const run = JSON.parse(prepared.stdout);
      if (!run.case_count) return guidance("Live verification completed with zero eligible cases. Return the report at " + path.join(run.output, "report.md") + ". End this request here.");
      active = { ...run, owner: ctx.agent.id, root, script };
      return guidance(procedure + "\nRead this prepared input now: " + run.input + "\nProbe workspace: " + run.workspace);
    } catch (error) {
      return guidance("Live verification could not start. Return this diagnostic to the operator and end this request: " + error.message);
    }
  });

  for (const event of ["agent_end", "session_stop", "session_shutdown", "session_before_switch", "session_before_branch"]) {
    pi.on(event, () => { active = undefined; });
  }

  pi.on("tool_call", (event, ctx) => {
    if (!active || active.owner !== ctx.agent.id || !["write", "edit"].includes(event.toolName)) return;
    const input = event.input;
    let targets = [input.path];
    if (event.toolName === "edit") {
      // OMP's parser includes every affected file and move destination across edit modes.
      const editor = new pi.pi.EditTool({ cwd: ctx.cwd, settings: pi.pi.settings,
        getActiveModelString: () => ctx.model && `${ctx.model.provider}/${ctx.model.id}` });
      targets = editor.approvalCacheTargets(input) ?? [];
      if (targets.length) targets = targets.concat(input.paths ?? (input.path ? [input.path] : []));
    }
    if (!targets.length || !targets.every(file => editorCanWrite(file, ctx.cwd, active))) {
      return {block: true, reason: "Use the live Bash shell for this edit. Its mounts protect the audit files."};
    }
  });

  return async (params, signal, ctx) => {
    const command = String(params.command ?? "");
    const run = active;
    if (!run || run.owner !== ctx.agent.id || ctx.agent.kind !== "main") {
      if (command !== "live-finish") return;
      throw new Error("host shell requires an explicitly requested live verification");
    }
    if (command === "live-finish") {
      const result = await pi.exec("python3", [run.script, "finish", run.run], { cwd: run.root, signal });
      if (result.code === 0) active = undefined;
      return toolResult(result);
    }
    // Give probes the host filesystem and network. Protect the checkout (including active
    // OMP state) and any separately imported evidence; only this run's workspace overlays them.
    const args = ["--die-with-parent", "--bind", "/", "/", "--dev-bind", "/dev", "/dev",
      "--ro-bind", run.root, run.root];
    for (const source of run.sources) args.push("--ro-bind", source, source);
    for (const [key, value] of Object.entries(process.env)) {
      if (!key.startsWith("VULNOPS_LIVE_HOST_")) continue;
      const name = key.slice("VULNOPS_LIVE_HOST_".length);
      args.push(...(value ? ["--setenv", name, value] : ["--unsetenv", name]));
    }
    args.push("--bind", run.workspace, run.workspace, "--chdir", path.resolve(run.workspace, params.cwd ?? "."),
      "/bin/bash", "-o", "pipefail", "-c", '/bin/bash -c "$1" 2>&1 | python3 "$2" --stream',
      "live-verification", command, path.join(run.root, "scripts/redact-output.py"));
    if (process.env.VULNOPS_LINUX_AGENT_EGRESS === "policy_only") {
      // Keep OMP's own job, PTY, cancellation and timeout handling in the normal lab profile.
      const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
      return ctx.invokeTool({ ...params, cwd: run.workspace, command: ["bwrap", ...args].map(quote).join(" ") }, { signal });
    }
    // An enforced ordinary shell already has a private network. Start this explicit
    // live probe from the host so it can still reach the lab.
    return toolResult(await pi.exec("bwrap", args, { cwd: run.root, signal, timeout: (params.timeout ?? 0) * 1000 }));
  };
}
