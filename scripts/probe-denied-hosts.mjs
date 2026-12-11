#!/usr/bin/env node
// Periodic re-verification probe for the upstream-refusal explanation
// host table (src/index.js bpUpstreamDeniedPage, q-0077..q-0086).
//
//   node scripts/probe-denied-hosts.mjs [--rounds N] [--json]
//                                       [--base https://bunproxy.s0u7a.net]
//
// Fetches every registered host and the negative controls through the
// production proxy with HTML-navigation headers (curl subprocess, so
// the ambient egress-proxy env is honoured; no browser, no redirect
// following) and classifies each response:
//
//   EXPLAINED     explanation HTML served (registration fired), with
//                 status/Content-Type/Cache-Control invariants held
//   RAW-CHALLENGE Cloudflare challenge passed through unexplained
//   RAW-DENY      codeberg/opendev refusal passed through unexplained
//   REDIRECT      3xx (proxy-rewritten Location decoded and recorded)
//   OK            200 with no refusal markers
//   OTHER         anything else (status recorded)
//   NETWORK       curl itself failed (no HTTP response)
//
// Per-host expected class sets encode the known response-class split
// (q-0085/q-0086: downloads root answers 404 to curl nav, sourceforge
// .io draws redirect to the apex), so an unexpected class on a
// registered host -- the shape a condition drift actually takes --
// alerts instead of passing silently. A registered host with no
// EXPLAINED and no RAW in a run is reported DORMANT: one run cannot
// distinguish challenge disappearance from a non-challenge draw, so
// disappearance is judged over repeated runs.
// Extra controls: subresource fetches on one host per refusal family
// and a *.sourceforge.io project subdomain must never be EXPLAINED
// (fail-open / apex-only registration guards).
//
// Exit codes: 0 clean, 1 ALERT (registered host broken/unexpected, or
// a control unexpectedly EXPLAINED), 2 probe fault (sanity control
// failed or every fetch NETWORK), 3 NOTICE only (negative control
// newly answering RAW-CHALLENGE/RAW-DENY: registration review
// candidate, not an outage).
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const ROUNDS = Math.max(1, Number(opt("--rounds", "3")) || 3);
const BASE = opt("--base", "https://bunproxy.s0u7a.net").replace(/\/$/, "");
const JSON_OUT = args.includes("--json");

// [target, expected classes] -- anything outside the set alerts.
const REGISTERED = [
  ["https://sourceforge.net/", ["EXPLAINED", "REDIRECT", "OK"]],
  ["https://www.sourceforge.net/", ["EXPLAINED", "REDIRECT", "OK"]],
  // root is not a user URL: curl nav draws 404, browsers redirect to
  // the apex, some clients draw the challenge (q-0085).
  ["https://downloads.sourceforge.net/",
   ["EXPLAINED", "REDIRECT", "OK", "OTHER"]],
  ["https://sourceforge.io/", ["EXPLAINED", "REDIRECT", "OK"]],
  ["https://stackoverflow.com/questions",
   ["EXPLAINED", "REDIRECT", "OK"]],
  ["https://codeberg.org/", ["EXPLAINED", "OK"]],
  ["https://opendev.org/", ["EXPLAINED", "OK"]],
];
// [target, reviewed RAW classes]: a RAW class listed here was already
// reviewed and rejected for registration, so it no longer raises
// NOTICE; any other RAW class still does.
const NEGATIVE = [
  ["https://www.stackoverflow.com/questions", []], // 302 -> apex (covered)
  // q-0089: curl-UA nav draws RAW-CHALLENGE through the proxy, but the
  // identical split holds direct (PC home line + VM: curl UA 403
  // challenge, browser UA 200 real page both ways; fresh headless
  // Chrome stuck on the challenge direct AND proxied). No proxied-only
  // differential, so registration was rejected and this stays a
  // negative control with the reviewed class recorded.
  ["https://www.phoronix.com/", ["RAW-CHALLENGE"]],
  ["https://www.nytimes.com/", []],
];
const SANITY = ["https://example.com/"];
// Must never come back EXPLAINED (1 round each).
const NEVER_EXPLAINED = [
  ["subresource", "https://sourceforge.net/"],
  ["subresource", "https://codeberg.org/"],
  ["subresource", "https://opendev.org/"],
  ["nav", "https://keepass.sourceforge.io/"], // *.sourceforge.io
];

const HEADERS = {
  nav: ["-H", "Accept: text/html,application/xhtml+xml",
        "-H", "Sec-Fetch-Dest: document",
        "-H", "Sec-Fetch-Mode: navigate"],
  subresource: ["-H", "Accept: */*", "-H", "Sec-Fetch-Dest: image"],
};

const work = await mkdtemp(join(tmpdir(), "bp-probe-"));
let seq = 0;
async function fetchViaProxy(target, kind = "nav") {
  const url = BASE + "/proxy?__proxy_target__=" + encodeURIComponent(target);
  const headFile = join(work, "h" + seq), bodyFile = join(work, "b" + seq);
  seq++;
  // Headers/body/status on separate channels: parsing `curl -i`
  // output can mistake an egress-proxy CONNECT block for a 200.
  const code = await new Promise((resolve) => {
    execFile("curl",
      ["-s", "--compressed", "--max-time", "30", "--connect-timeout", "10",
       "-D", headFile, "-o", bodyFile, "-w", "%{http_code}",
       ...HEADERS[kind], url],
      (err, stdout) => resolve({ err, stdout: (stdout || "").trim() }));
  });
  let head = "", body = "";
  try { head = await readFile(headFile, "utf8"); } catch {}
  try { body = await readFile(bodyFile, "utf8"); } catch {}
  // Last header block wins (CONNECT / 1xx blocks precede the real one).
  const blocks = head.split(/\r\n\r\n/).filter((b) => /^HTTP\//.test(b));
  const last = blocks.length ? blocks[blocks.length - 1] : "";
  const status = Number(code.stdout) || 0;
  const header = (name) => {
    const m = last.match(new RegExp("^" + name + ":\\s*(.*)$", "im"));
    return m ? m[1].trim() : "";
  };
  let location = header("location");
  const lt = location.match(/__proxy_target__=([^&]+)/);
  if (lt) { try { location = decodeURIComponent(lt[1]); } catch {} }
  return {
    status, location, body,
    cfMitigated: header("cf-mitigated").toLowerCase(),
    contentType: header("content-type").toLowerCase(),
    cacheControl: header("cache-control").toLowerCase(),
    error: code.err ? String(code.err.message || code.err) : "",
  };
}

function classify(r) {
  if (!r.status) return "NETWORK";
  if (r.body.includes("refused this proxied request") &&
      r.body.includes("BunProxy cannot fetch")) {
    // Explanation invariants (bpDeniedPage): html + no-store, so the
    // synthetic page can never alternate with the raw refusal.
    return r.contentType.startsWith("text/html") &&
      r.cacheControl.includes("no-store") ? "EXPLAINED" : "EXPLAINED-BAD";
  }
  if ((r.status === 403 || r.status === 429) &&
      r.cfMitigated === "challenge" &&
      r.body.includes("/cdn-cgi/challenge-platform/")) return "RAW-CHALLENGE";
  if (r.status === 403 && r.contentType.startsWith("text/plain") &&
      r.body.trim() === "Access denied.") return "RAW-DENY";
  if (r.status === 200 && r.body.includes("Oh noes!") &&
      r.body.includes("Anubis") && !r.body.includes("Making sure you") &&
      [...r.body.matchAll(
        /(?:Access Denied: error code|アクセス拒否[:：] ?エラーコード) ([0-9a-f]{16})\./g)
      ].length === 1) return "RAW-DENY";
  if (r.status >= 300 && r.status < 400) return "REDIRECT";
  if (r.status === 200) return "OK";
  return "OTHER";
}

const results = [];
let alerts = 0, notices = 0, faults = 0, fetches = 0, network = 0;
async function probe(kind, target, expected, rounds, fetchKind = "nav") {
  const rs = [];
  for (let i = 0; i < rounds; i++) {
    const r = await fetchViaProxy(target, fetchKind);
    fetches++;
    const cls = classify(r);
    if (cls === "NETWORK") network++;
    rs.push({ cls, status: r.status, location: r.location,
              cfMitigated: r.cfMitigated, bytes: r.body.length,
              error: r.error });
  }
  const classes = rs.map((x) => x.cls);
  let verdict = "info";
  if (kind === "registered") {
    if (classes.some((c) => !expected.includes(c) && c !== "NETWORK"))
      verdict = "ALERT";
    else if (!classes.includes("EXPLAINED")) verdict = "DORMANT";
  } else if (kind === "negative") {
    if (classes.some((c) => c.startsWith("EXPLAINED"))) verdict = "ALERT";
    else if (classes.some((c) => c.startsWith("RAW-") &&
             !(expected || []).includes(c))) verdict = "NOTICE";
  } else if (kind === "never-explained") {
    if (classes.some((c) => c.startsWith("EXPLAINED"))) verdict = "ALERT";
  } else if (kind === "sanity") {
    if (classes.some((c) => c !== "OK")) verdict = "FAULT";
  }
  if (verdict === "ALERT") alerts++;
  if (verdict === "NOTICE") notices++;
  if (verdict === "FAULT") faults++;
  results.push({ kind, target, fetchKind, verdict, rounds: rs });
  if (!JSON_OUT) {
    const summary = rs.map((x) =>
      x.cls + "(" + (x.status || "ERR") + ")" +
      (x.location ? "->" + x.location.slice(0, 70) : "")).join(" ");
    console.log(verdict.padEnd(8) + kind.padEnd(16) +
      (fetchKind === "nav" ? "" : fetchKind + " ") + target + "  " + summary);
  }
}

for (const [target, expected] of REGISTERED)
  await probe("registered", target, expected, ROUNDS);
for (const [target, reviewed] of NEGATIVE)
  await probe("negative", target, reviewed, ROUNDS);
for (const [fetchKind, target] of NEVER_EXPLAINED)
  await probe("never-explained", target, null, 1, fetchKind);
for (const target of SANITY) await probe("sanity", target, null, 1);
await rm(work, { recursive: true, force: true });

if (fetches && network === fetches) faults++;
const exit = faults ? 2 : alerts ? 1 : notices ? 3 : 0;
if (JSON_OUT) console.log(JSON.stringify(
  { base: BASE, rounds: ROUNDS, at: new Date().toISOString(),
    alerts, notices, faults, exit, results }, null, 2));
else console.log(`\nalerts=${alerts} notices=${notices} faults=${faults} exit=${exit}`);
process.exit(exit);
