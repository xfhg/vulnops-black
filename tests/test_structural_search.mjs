import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { structuralSearchGuard } from "../.omp/guards/structural-search.mjs";

test("only the pilot actor may search a specific inventory file using an offline grammar", {skip: process.platform !== "linux"}, () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "vulnops-ast-"));
  const check = (file, lang, agent = { kind: "sub", name: "vulnops-deepdive-chunk" }) =>
    structuralSearchGuard({toolName: "ast_grep", input: {path: file, lang}}, {agent});
  try {
    for (const dir of [".harness", "bins", "config", "target/one", "target/two"]) mkdirSync(path.join(root, dir), {recursive:true});
    process.env.VULNOPSV3_ROOT = root;
    process.env.PI_NATIVES_DIR = path.join(root, "bins");
    process.env.VULNOPS_LAUNCHER_SESSION_ID = "probe";
    writeFileSync(path.join(root,"bins/.omp.version"), "v19.2.1");
    writeFileSync(path.join(root,"config/offline-pack.linux_amd64.lock.json"), JSON.stringify({
      grammar_assets:{members:[{language:"php",target:"missing.wasm",installed_size:123}]}
    }));
    writeFileSync(path.join(root,".harness/audit-context.json"), JSON.stringify({
      source_root:path.join(root,"target"), repositories:[{path:"one"}], launcher_session_id:"probe"
    }));
    const file = path.join(root,"target/one/code.py"), other = path.join(root,"target/two/code.py");
    writeFileSync(file,"pass\n");
    writeFileSync(other,"pass\n");
    symlinkSync(other, file + ".link");
    assert.equal(check(file,"python"), undefined);
    for (const suffix of ["\u00a0name", " www.example.invalid", ",other.py"]) {
      writeFileSync(file + suffix, "pass\n");
      assert.equal(check(file + suffix,"python").block, true);
    }
    process.env.VULNOPS_AUDIT_CONTEXT = path.join(root,"alternate.json");
    writeFileSync(process.env.VULNOPS_AUDIT_CONTEXT, JSON.stringify({
      source_root:path.join(root,"target"), repositories:[{path:"two"}], launcher_session_id:"probe"
    }));
    assert.equal(check(other,"python"), undefined);
    assert.equal(check(file,"python").block, true);
    delete process.env.VULNOPS_AUDIT_CONTEXT;
    for (const denied of [undefined, ".", "https://example.invalid/a.py", "agent://Main", file+";"+other,
      JSON.stringify([file,other]), file+".link", path.dirname(file), other, root+"/target/one/*.py"]) {
      assert.equal(check(denied, "python").block, true);
    }
    for (const lang of [undefined, "", "php", "made-up"]) assert.equal(check(file,lang).block,true);
    assert.equal(check(file,"python",{kind:"main",name:"main"}).block,true);
    assert.equal(check(file,"python",{kind:"sub",name:"vulnops-verify-one"}).block,true);
    writeFileSync(path.join(root,"bins/.omp.version"), "v18.13.1");
    assert.equal(check(file,"python").block,true);
  } finally { rmSync(root, {recursive:true,force:true}); }
});
