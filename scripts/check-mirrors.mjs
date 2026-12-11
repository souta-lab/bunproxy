#!/usr/bin/env node
// Health-check mirrors and manage reserve promotion.
//
//   node scripts/check-mirrors.mjs [--json]
//     Check the public listed pool (mirrors.json).
//   node scripts/check-mirrors.mjs --private
//     Also check reserve mirrors from mirrors.private.json
//     (gitignored; reserves are never published until promoted).
//   node scripts/check-mirrors.mjs --promote [--apply]
//     If a listed mirror is dead and a healthy reserve exists, print
//     the swap plan. With --apply, perform the swap in mirrors.json
//     and BP_MIRRORS (src/index.js), remove the promoted reserve from
//     the private registry, and print the deploy command. Deploying
//     stays a human step on purpose.
//
// Checks per mirror: health endpoint answers, landing canonical
// points at the official LP, footer links back, proxied response
// carries X-Robots-Tag: noindex. Also warns when the listed pool
// concentrates on one registrable domain (one category registration
// then takes out every address at once).
import { readFile, writeFile } from "node:fs/promises";

const root = new URL("../", import.meta.url);
const reg = JSON.parse(await readFile(new URL("mirrors.json", root), "utf8"));
const official = reg.official.replace(/\/$/, "");
const args = process.argv.slice(2);
let priv = { mirrors: [] };
if (args.includes("--private") || args.includes("--promote")) {
  try { priv = JSON.parse(await readFile(new URL("mirrors.private.json", root), "utf8")); }
  catch { console.error("mirrors.private.json not found (copy mirrors.private.example.json)"); }
}

// Registrable-domain approximation: last two labels, except known
// shared suffixes where the registrable unit is three labels.
const SHARED_SUFFIXES = ["f5.si", "github.io", "workers.dev", "pages.dev", "co.jp", "or.jp", "ne.jp", "ac.jp", "co.uk", "com.au"];
function registrable(host) {
  const labels = host.split(".");
  const suffix2 = labels.slice(-2).join(".");
  return SHARED_SUFFIXES.includes(suffix2) ? labels.slice(-3).join(".") : suffix2;
}
function concentrationWarnings(mirrors) {
  const byDomain = {};
  for (const m of mirrors) (byDomain[registrable(m.host)] ||= []).push(m.host);
  return Object.entries(byDomain)
    .filter(([, hosts]) => hosts.length > 1)
    .map(([d, hosts]) => `WARN domain concentration: ${hosts.length} listed mirrors under ${d} (${hosts.join(", ")}) -- one category registration can block them together; spread new mirrors across registrable domains/owners.`);
}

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

const listedResults = [];
for (const m of reg.mirrors) listedResults.push(await check(m));
const reserveResults = [];
for (const m of priv.mirrors || []) reserveResults.push(await check(m));

if (args.includes("--json")) {
  console.log(JSON.stringify({ listed: listedResults, reserve: reserveResults,
    warnings: concentrationWarnings(reg.mirrors) }, null, 2));
} else {
  for (const r of [...listedResults, ...reserveResults])
    console.log(`${r.ok ? "OK " : "NG "} ${r.host} (${r.role}) health=${r.checks.health ?? "-"} canonical=${r.checks.canonical ?? "-"} footer=${r.checks.footerOfficial ?? "-"} proxyNoindex=${r.checks.proxyNoindex ?? "-"}${r.error ? " " + r.error : ""}`);
  for (const w of concentrationWarnings(reg.mirrors)) console.log(w);
}

if (args.includes("--promote")) {
  const dead = listedResults.filter((r) => !r.ok && r.role !== "official");
  const healthyReserves = reserveResults.filter((r) => r.ok);
  if (!dead.length) console.log("promote: no dead listed mirrors, nothing to do.");
  else if (!healthyReserves.length) console.log(`promote: ${dead.length} dead listed mirror(s) but no healthy reserve in mirrors.private.json.`);
  else {
    const pairs = dead.map((d, i) => ({ out: d.host, into: healthyReserves[i]?.host })).filter((p) => p.into);
    for (const p of pairs) console.log(`promote plan: ${p.out} (dead) -> ${p.into} (reserve)`);
    if (args.includes("--apply")) {
      let indexJs = await readFile(new URL("src/index.js", root), "utf8");
      for (const p of pairs) {
        const entry = reg.mirrors.find((m) => m.host === p.out);
        const reserve = priv.mirrors.find((m) => m.host === p.into);
        Object.assign(entry, reserve, { role: "listed", added: new Date().toISOString().slice(0, 10) });
        priv.mirrors = priv.mirrors.filter((m) => m.host !== p.into);
        indexJs = indexJs.replaceAll(`"${p.out}"`, `"${p.into}"`);
      }
      await writeFile(new URL("mirrors.json", root), JSON.stringify(reg, null, 2) + "\n");
      await writeFile(new URL("mirrors.private.json", root), JSON.stringify(priv, null, 2) + "\n");
      await writeFile(new URL("src/index.js", root), indexJs);
      console.log("promote applied. Next: review the diff, commit, push, then deploy the official worker (bunx wrangler deploy --config wrangler.jsonc).");
    } else console.log("promote: dry run only. Re-run with --apply to perform the swap.");
  }
}
process.exit(listedResults.every((r) => r.ok) ? 0 : 1);
