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
  if (run.scoped && !inside(run.workspace, file)) return false;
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
  const cancelActive = async () => {
    const run = active;
    if (run) {
      const args = run.scoped ? [run.engineScript, "cancel", "--run", run.run] : [run.script, "cancel", run.run];
      const result = await pi.exec("python3", args, {cwd: run.root, timeout: 0});
      if (result.code !== 0) throw new Error(result.stderr?.trim() || "live-engine cleanup failed");
    }
    active = undefined;
  };
  pi.registerCommand("verify-live", {
    description: "Verify findings directly. Use --check for HTTP status only, --case ID to focus on one finding, or --engine artex|antifox|strix|both for investigation. Add --from-audit to include confirmed findings.",
    handler: async (args, ctx) => {
      // Handle a reachability check here. Sending a user message starts inference.
      if (!args.includes("--check")) return pi.sendUserMessage(("verify-live " + args).trim());
      const argv = parseArgs(args);
      if (!argv || argv[0] !== "--check" || !(argv.length === 1 ||
          (argv.length === 3 && argv[1] === "--scope" && argv[2] && !argv[2].startsWith("--")))) {
        return ctx.ui.notify("Use /verify-live --check [--scope file] alone.", "error");
      }
      if (process.platform !== "linux" || ctx.agent.kind !== "main" || active || sessionState(ctx).busy) {
        return ctx.ui.notify("Run endpoint checks from an idle main session on the Linux auditor.", "error");
      }
      const root = path.resolve(process.env.VULNOPSV3_ROOT ?? ctx.cwd);
      const result = await pi.exec("python3", [path.join(root, "scripts/live_check.py"), ...argv.slice(1)],
        {cwd: root, timeout: 10000});
      const message = result.killed ? "Endpoint check timed out." : [result.stdout, result.stderr].join("\n").trim();
      ctx.ui.notify(message, result.code === 0 && !result.killed ? "info" : "warning");
    },
  });
  pi.registerCommand("scan-live", {
    description: "Discover live weaknesses with AntiFox (default), ARTEX, Strix, or both. Options: --engine artex|antifox|strix|both, --scope file, --blind to omit source and audit links.",
    handler: async (args) => pi.sendUserMessage(("scan-live " + args).trim()),
  });

  pi.on("before_agent_start", async (event, ctx) => {
    if (ctx.agent.kind !== "main") return;
    const prompt = event.prompt.trim();
    const named = /^(verify-live|scan-live)(?:\s|$)/.exec(prompt);
    if (!named && !plainRequest.test(prompt)) {
      if (active && /^(?:stop|cancel|abort)(?: live(?: testing)?)?[.!]?$/i.test(prompt)) await cancelActive();
      else if (active) {
        active.suspended = !/^continue live[.!]?$/i.test(prompt);
        return {systemPrompt: [...event.systemPrompt, active.suspended
          ? "Report existing progress only. The live run remains owned. Do not start or cancel work."
          : active.guidance]};
      }
      return;
    }
    const root = path.resolve(process.env.VULNOPSV3_ROOT ?? ctx.cwd);
    const guidance = (text) => ({ systemPrompt: [...event.systemPrompt, text] });
    try {
      await cancelActive();
      if (process.platform !== "linux") throw new Error("live verification requires the Linux auditor host");
      const { busy, baseline } = sessionState(ctx);
      if (busy) throw new Error("finish or stop the active Advantage execution first");
      const discovery = named?.[1] === "scan-live";
      const parsed = named ? parseArgs(prompt)?.slice(1) : [];
      if (!parsed) throw new Error("invalid live command arguments");
      const positions = [], options = [], seen = new Set();
      for (let i = 0; i < parsed.length; i++) {
        const raw = parsed[i];
        if (!raw.startsWith("--")) { positions.push(raw); continue; }
        if (raw === (discovery ? "--blind" : "--from-audit") && !seen.has(raw)) {
          seen.add(raw); options.push(raw);
          continue;
        }
        const equal = raw.indexOf("=");
        const flag = equal < 0 ? raw : raw.slice(0, equal);
        const value = equal < 0 ? parsed[++i] : raw.slice(equal + 1);
        if (!(["--engine", "--scope"].includes(flag) || (!discovery && flag === "--case")) || seen.has(flag) || !value || value.startsWith("--")) throw new Error("invalid or duplicate " + flag);
        if (flag === "--engine" && !(discovery ? ["artex", "antifox", "strix", "both"] : ["direct", "artex", "antifox", "strix", "both"]).includes(value)) throw new Error("invalid live engine");
        seen.add(flag); options.push(flag, value);
      }
      if (positions.length > (discovery ? 0 : 2)) throw new Error(discovery ? "usage: /scan-live [--engine artex|antifox|strix|both] [--blind] [--scope file]" : "usage: /verify-live [audit-directory [advantage-directory]] [--case ID] [--engine direct|artex|antifox|strix|both] [--from-audit] [--scope file]");
      if (!discovery && !positions.length && baseline) positions.push(baseline);
      const script = path.join(root, discovery ? "scripts/live-assessment.py" : "scripts/live-verification.py");
      const prepared = await pi.exec("python3", [script, "prepare", ...positions, ...options], { cwd: root, timeout: 0 });
      if (prepared.code !== 0) throw new Error(prepared.stderr.trim() || "live intake failed");
      const run = JSON.parse(prepared.stdout);
      if (!discovery && !run.case_count) return guidance("Live verification completed with zero eligible cases. Return the report at " + path.join(run.output, "report.md") + ". End this request here.");
      let procedure = discovery ? "" : readFileSync(path.join(root, ".omp/main/vulnops-live-verification.md"), "utf8");
      if (run.scoped) procedure += "\n" + readFileSync(path.join(root, ".omp/main/vulnops-live-engines.md"), "utf8");
      active = { ...run, owner: ctx.agent.id, root, script, engineScript: path.join(root, "scripts/live-engines.py") };
      active.guidance = procedure + "\nRead this prepared input now: " + run.input + "\nProbe workspace: " + run.workspace;
      return guidance(active.guidance);
    } catch (error) {
      return guidance("Live testing could not start. Return this diagnostic to the operator and end this request: " + error.message);
    }
  });

  pi.on("agent_end", async () => { if (active) active.suspended = true; });
  for (const event of ["session_stop", "session_shutdown", "session_before_switch", "session_before_branch"]) {
    pi.on(event, cancelActive);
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
    if (run?.suspended && run.owner === ctx.agent.id) throw new Error("Live work is suspended. Use continue live or stop.");
    if (!run || run.owner !== ctx.agent.id || ctx.agent.kind !== "main") {
      if (!/^live-(finish|engines|replay|continue)(?:\s|$)/.test(command)) return;
      throw new Error("host shell requires explicitly requested live testing");
    }
    if (command === "live-continue") {
      const args = run.scoped ? [run.engineScript, "continue", "--input", run.input] : [run.script, "continue", run.run];
      return toolResult(await pi.exec("python3", args, {cwd: run.root, signal, timeout: 0}));
    }
    if (command === "live-finish") {
      const args = run.scoped ? [run.engineScript, "finish", "--input", run.input] : [run.script, "finish", run.run];
      const result = await pi.exec("python3", args, { cwd: run.root, signal, timeout: 0 });
      if (result.code === 0) active = undefined;
      return toolResult(result);
    }
    if (!run.scoped && /^live-replay(?:\s|$)/.test(command)) {
      const argv = parseArgs(command);
      if (!argv || argv.length !== 2) throw new Error("usage: live-replay helpers/check.py");
      return toolResult(await pi.exec("python3", [run.script, "replay", run.run, argv[1]], {cwd: run.root, signal, timeout: 0}));
    }
    if (run.scoped) {
      let args;
      if (command === "live-engines") {
        args = ["run", "--input", run.input];
      } else if (/^live-replay(?:\s|$)/.test(command)) {
        const argv = parseArgs(command);
        if (!argv || argv.length !== 2) throw new Error("usage: live-replay helpers/check.py");
        args = ["replay", "--input", run.input, "--helper", argv[1]];
      } else {
        args = ["shell", "--input", run.input, "--cwd", path.resolve(run.workspace, params.cwd ?? "."),
          "--command", command];
      }
      return toolResult(await pi.exec("python3", [run.engineScript, ...args], {cwd: run.root, signal, timeout: 0}));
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
      return ctx.invokeTool({ ...params, timeout: 0, cwd: run.workspace, command: ["bwrap", ...args].map(quote).join(" ") }, { signal });
    }
    // An enforced ordinary shell already has a private network. Start this explicit
    // live probe from the host so it can still reach the lab.
    return toolResult(await pi.exec("bwrap", args, { cwd: run.root, signal, timeout: 0 }));
  };
}
