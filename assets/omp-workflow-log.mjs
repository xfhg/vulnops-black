// A single nonblocking FIFO write fits POSIX PIPE_BUF, including on macOS.
// Only the host service can open the spool, resolve credentials, or upload.
import { constants, closeSync, fstatSync, openSync, writeSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";

const stops = new Set(["stop", "length", "toolUse", "error", "aborted"]);
const tools = new Set("read write edit bash grep glob lsp task wait yield todo ast_grep".split(" "));
export const fifoPath = process.platform === "darwin" ? "/var/db/vulnops-log-input/events" : "/var/run/vulnops-log/events";
export const opaqueId = value => createHash("sha256").update(String(process.env.VULNOPS_LOG_SESSION))
  .update("\0").update(String(value)).digest("hex");

export function producer(role, fifo = fifoPath) {
  const capture = process.env.VULNOPS_LOG_SESSION;
  const session = randomUUID();
  let sequence = 0, missed = 0;
  return (event, fields = {}) => {
    if (!capture || !/^(audit|advantage|remediation)-\d{8}T\d{6}Z-\d{1,12}-\d{1,12}$/.test(capture)) return;
    const record = { capture, session, seq: ++sequence, role, event, time: Date.now(), ...fields };
    if (missed) record.missed = missed;
    const data = Buffer.from(JSON.stringify(record) + "\n");
    let fd;
    try {
      if (data.length > 512) throw new Error();
      fd = openSync(fifo, constants.O_WRONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
      if (!fstatSync(fd).isFIFO() || writeSync(fd, data) !== data.length) throw new Error();
      missed = 0;
    } catch {
      missed++;
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  };
}

export default function workflowLog(api, fifo = fifoPath) {
  const calls = new Map();
  let log;
  const send = (ctx, event, fields) => {
    if (!log || event === "session_start") log = producer(ctx.agent?.kind === "main" ? "controller" : "worker", fifo);
    log(event, fields);
  };
  let unsubscribe;
  api.on("session_start", (_, ctx) => {
    unsubscribe?.();
    calls.clear();
    unsubscribe = api.events?.on("task:subagent:lifecycle", onWorker);
    send(ctx, "session_start", ctx.agent?.id ? { agent: opaqueId(ctx.agent.id) } : {});
  });
  api.on("turn_start", (e, ctx) => send(ctx, "turn_start", turn(e)));
  api.on("turn_end", (e, ctx) => {
    const fields = turn(e), m = e.message;
    if (m?.role === "assistant") {
      if (stops.has(m.stopReason)) fields.stop = m.stopReason;
      for (const key of ["input", "output", "cacheRead", "cacheWrite", "totalTokens"]) {
        const n = m.usage?.[key];
        if (Number.isSafeInteger(n) && n >= 0) fields[key] = n;
      }
    }
    send(ctx, "turn_end", fields);
  });
  for (const name of ["tool_call", "tool_execution_end"]) {
    api.on(name, (e, ctx) => {
      const fields = { tool: tools.has(e.toolName) ? e.toolName : "other" };
      if (e.toolCallId) fields.call = opaqueId(e.toolCallId);
      if (name === "tool_call" && e.toolName === "task" && e.toolCallId) {
        const tasks = Array.isArray(e.input?.tasks) ? e.input.tasks : [e.input];
        calls.set(e.toolCallId, new Set(tasks.keys()));
      }
      if (name === "tool_execution_end") {
        fields.status = e.isError ? "failed" : "ok";
        if (e.isError) calls.delete(e.toolCallId);
      }
      send(ctx, name, fields);
    });
  }
  // A parent owns this notification even if a worker fails before session_start.
  function onWorker(e) {
    const pending = calls.get(e.parentToolCallId);
    if (!pending?.has(e.index)) return;
    const status = { started: "running", completed: "completed", failed: "failed", aborted: "cancelled" }[e.status];
    if (!status) return;
    log?.("worker_lifecycle", { call: opaqueId(e.parentToolCallId), agent: opaqueId(e.id), status });
    if (status !== "running") {
      pending.delete(e.index);
      if (!pending.size) calls.delete(e.parentToolCallId);
    }
  }
  api.on("session_shutdown", (_, ctx) => {
    send(ctx, "session_shutdown");
    calls.clear();
    unsubscribe?.();
    unsubscribe = undefined;
  });
}

function turn(e) {
  return Number.isSafeInteger(e.turnIndex) && e.turnIndex >= 0 ? { turn: e.turnIndex } : {};
}
