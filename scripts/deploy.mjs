#!/usr/bin/env node
// Deploy + IndexNow notification in one step, so search engines are
// told about the official pages after every deploy without anyone
// having to remember the second command.
//
// Usage: node scripts/deploy.mjs [extra wrangler args...]
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// bunx may live in ~/.bun/bin without being on PATH (non-login shells).
const bunxHome = join(homedir(), ".bun", "bin", "bunx");
const bunx = existsSync(bunxHome) ? bunxHome : "bunx";

const deploy = spawnSync(
  bunx,
  ["wrangler", "deploy", "--config", "wrangler.jsonc", ...process.argv.slice(2)],
  { stdio: "inherit" },
);
if (deploy.status !== 0) process.exit(deploy.status ?? 1);

const notify = spawnSync("node", ["scripts/indexnow-submit.mjs"], { stdio: "inherit" });
if (notify.status !== 0) {
  console.error("deploy succeeded but IndexNow submission failed; rerun: node scripts/indexnow-submit.mjs");
  process.exit(notify.status ?? 1);
}
