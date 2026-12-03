// OMP adds ast_grep to grep-enabled agents when astGrep.enabled is set.
import { readFileSync, realpathSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";

const builtIn = new Set("bash c cpp css diff go html java javascript json markdown python regex rust toml tsx typescript yaml".split(" "));
const fallback = { block: true, reason: "Structural search requires the Linux deep-dive worker, one canonical source file, and an installed grammar. Continue with grep and read." };

function inside(parent, child) {
  return child === parent || child.startsWith(parent + path.sep);
}

export function structuralSearchGuard(event, ctx) {
  if (event.toolName !== "ast_grep") return;
  if (process.platform !== "linux" || ctx.agent?.kind !== "sub" || ctx.agent.name !== "vulnops-deepdive-chunk") return fallback;
  try {
    const { path: file, lang } = event.input;
    // Reject every OMP selector, list, glob and path rewrite before it reaches its resolver.
    if (typeof file !== "string" || !/^\/[\w./-]+$/u.test(file) ||
        realpathSync(file) !== file || !statSync(file).isFile()) return fallback;
    const root = realpathSync(process.env.VULNOPSV3_ROOT);
    if (readFileSync(path.join(root, "bins/.omp.version"), "utf8").trim().replace(/^v/, "") !== "19.2.1") return fallback;
    const context = JSON.parse(readFileSync(process.env.VULNOPS_AUDIT_CONTEXT || path.join(root, ".harness/audit-context.json"), "utf8"));
    const source = realpathSync(context.source_root);
    if (!inside(realpathSync(path.join(root, "target")), source) ||
        !context.launcher_session_id || context.launcher_session_id !== process.env.VULNOPS_LAUNCHER_SESSION_ID ||
        !context.repositories.some(repo => {
          const base = realpathSync(path.resolve(source, repo.path));
          return inside(source, base) && inside(base, file);
        })) return fallback;

    if (builtIn.has(lang)) return;
    const lock = JSON.parse(readFileSync(path.join(root, "config/offline-pack.linux_amd64.lock.json"), "utf8"));
    const asset = lock.grammar_assets.members.find(member => member.language === lang);
    if (!asset || process.env.PI_NATIVES_DIR !== path.join(root, "bins")) return fallback;
    const grammar = path.join(root, "bins/grammars", asset.target);
    if (realpathSync(grammar) !== grammar || statSync(grammar).size !== asset.installed_size ||
        createHash("sha256").update(readFileSync(grammar)).digest("hex") !== asset.installed_sha256) return fallback;
  } catch {
    return fallback;
  }
}
