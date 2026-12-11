#!/usr/bin/env node
// Health-check every mirror in mirrors.json: health endpoint answers,
// landing page canonical points at the official LP, footer links back,
// and a proxied response carries X-Robots-Tag: noindex.
// Usage: node scripts/check-mirrors.mjs [--json]
import { readFile } from "node:fs/promises";

const reg = JSON.parse(await readFile(new URL("../mirrors.json", import.meta.url), "utf8"));
const official = reg.official.replace(/\/$/, "");

async function check(m) {
  const base = `https://${m.host}`;
  const out = { host: m.host, role: m.role, ok: false, checks: {} };
  try {
    const h = await fetch(`${base}/.well-known/bunproxy.json`, { signal: AbortSignal.timeout(15000) });
    out.checks.health = h.status;
    if (h.ok) { const j = await h.json(); out.version = j.version; out.owner = j.owner; }
    const lp = await fetch(`${base}/`, { signal: AbortSignal.timeout(15000) });
    const html = await lp.text();
    out.checks.landing = lp.status;
    out.checks.canonical = (html.match(/rel="canonical" href="([^"]+)"/) || [])[1] || null;
    out.checks.footerOfficial = html.includes(`${official}/mirrors`) || html.includes("BunProxy official");
    const px = await fetch(`${base}/proxy?__proxy_target__=${encodeURIComponent("https://example.com/")}`,
      { signal: AbortSignal.timeout(20000), redirect: "manual" });
    out.checks.proxy = px.status;
    out.checks.proxyNoindex = (px.headers.get("x-robots-tag") || "").includes("noindex");
    out.ok = out.checks.health === 200 && out.checks.landing === 200 &&
      out.checks.canonical === `${official}/` && out.checks.footerOfficial && out.checks.proxyNoindex;
  } catch (e) { out.error = String(e); }
  return out;
}

const results = [];
for (const m of reg.mirrors) results.push(await check(m));
if (process.argv.includes("--json")) console.log(JSON.stringify(results, null, 2));
else for (const r of results)
  console.log(`${r.ok ? "OK " : "NG "} ${r.host} (${r.role}) health=${r.checks.health ?? "-"} canonical=${r.checks.canonical ?? "-"} footer=${r.checks.footerOfficial ?? "-"} proxyNoindex=${r.checks.proxyNoindex ?? "-"}${r.error ? " " + r.error : ""}`);
process.exit(results.every((r) => r.ok) ? 0 : 1);
