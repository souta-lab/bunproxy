// Run all repo tests: node test/run.mjs
import { spawnSync } from "node:child_process";
let fail = 0;
for (const f of ["denied-hosts.test.mjs", "upstream-52x.test.mjs", "pure-helpers.test.mjs"]) {
  const r = spawnSync(process.execPath, [new URL(f, import.meta.url).pathname], { stdio: "inherit" });
  if (r.status !== 0) fail++;
}
process.exit(fail ? 1 : 0);
