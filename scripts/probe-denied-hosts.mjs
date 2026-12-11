#!/usr/bin/env node
// Periodic re-verification probe for the upstream-refusal explanation
// host table (src/index.js bpUpstreamDeniedPage, q-0077..q-0086).
//
//   node scripts/probe-denied-hosts.mjs [--rounds N] [--json]
//                                       [--ua curl|browser|both]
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
// Two UA axes (q-0090): the response class splits on UA, not on a
// random draw -- q-0088 measured sourceforge.io apex answering
// curl-UA nav with 301 to the apex (registration never fires, the
// host reads DORMANT) and browser-UA nav with the 403 challenge
// class 4/4 (registration fires). downloads.sourceforge.net splits
// the same way (curl-UA nav 404, browser-UA nav challenge, q-0090).
// A curl-UA-only probe therefore systematically misses the challenge
// class on exactly the hosts whose registration it exists to verify.
// The browser axis is the firing-proof axis and gets --rounds rounds
// (default 3); the curl axis is the legacy baseline / split contrast
// and gets 1 round when both axes run (--ua curl alone restores
// --rounds on the curl axis). Expected classes and reviewed RAW
// classes are per-axis: a class reviewed on one axis is a new fact
// on the other. The browser bundle is a Firefox UA plus the
// navigation headers Firefox sends (no sec-ch-ua: Firefox does not
// send client hints; no hand-written Accept-Encoding: --compressed
// advertises what curl can actually decode). It is still a synthetic
// client -- curl TLS fingerprint under a Firefox UA -- so if
// Cloudflare starts scoring that mismatch, this axis stops
// representing a real browser; real-browser checks stay a separate
// path. The UA string is pinned for reproducibility (Firefox 128,
// pinned 2026-12-11 q-0090); when it is bumped, record the date/q
// here, because the baseline classes may move with it.
//
// Per-host, per-axis expected class sets encode the known
// response-class split, so an unexpected class on a registered host
// -- the shape a condition drift actually takes -- alerts instead of
// passing silently. A registered host is DORMANT only when neither
// axis produced EXPLAINED or RAW: one run cannot distinguish
// challenge disappearance from a non-challenge draw, so
// disappearance is judged over repeated runs (and a disappearance
// claim needs a direct-connection check, not just proxied draws).
// EXPLAINED mixed with RAW on one axis alerts as intermittent: that
// request really did not get the explanation.
// Extra controls: subresource fetches on one host per refusal family
// and a *.sourceforge.io project subdomain must never be EXPLAINED
// on either axis (fail-open / apex-only registration guards; the
// keepass browser-axis RAW-CHALLENGE passthrough is the normal
// state, q-0088/q-0090).
//
// Exit codes: 0 clean, 1 ALERT (registered host broken/unexpected, or
// a control unexpectedly EXPLAINED), 2 probe fault (sanity control
// failed or every fetch NETWORK), 3 NOTICE only (negative control
// newly answering RAW-CHALLENGE/RAW-DENY on an axis where that class
// was not reviewed: registration review candidate, not an outage).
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
const UA_OPT = opt("--ua", "both");
if (!["curl", "browser", "both"].includes(UA_OPT)) {
  console.error("--ua must be curl|browser|both");
  process.exit(2);
}
const AXES = UA_OPT === "both" ? ["curl", "browser"] : [UA_OPT];

// [target, {axis: expected classes}] -- anything outside the set
// alerts. Browser-axis sets drop the curl-axis OTHER allowance on
// downloads: browser-UA nav drew the challenge 3/3 (q-0090), so an
// OTHER there is a new class to review, not a known draw. The curl
// OTHER(404) allowance is a period-dependent class (q-0085 curl nav
// drew challenge 16/16, q-0087/q-0090 curl nav draws 404), reviewed
// 2026-12-11; it is not a permanent unconditional allowance.
const REGISTERED = [
  ["https://sourceforge.net/",
   { curl: ["EXPLAINED", "REDIRECT", "OK"],
     browser: ["EXPLAINED", "REDIRECT", "OK"] }],
  ["https://www.sourceforge.net/",
   { curl: ["EXPLAINED", "REDIRECT", "OK"],
     browser: ["EXPLAINED", "REDIRECT", "OK"] }],
  ["https://downloads.sourceforge.net/",
   { curl: ["EXPLAINED", "REDIRECT", "OK", "OTHER"],
     browser: ["EXPLAINED", "REDIRECT", "OK"] }],
  ["https://sourceforge.io/",
   { curl: ["EXPLAINED", "REDIRECT", "OK"],
     browser: ["EXPLAINED", "REDIRECT", "OK"] }],
  ["https://stackoverflow.com/questions",
   { curl: ["EXPLAINED", "REDIRECT", "OK"],
     browser: ["EXPLAINED", "REDIRECT", "OK"] }],
  ["https://codeberg.org/",
   { curl: ["EXPLAINED", "OK"], browser: ["EXPLAINED", "OK"] }],
  ["https://opendev.org/",
   { curl: ["EXPLAINED", "OK"], browser: ["EXPLAINED", "OK"] }],
];
// [target, {axis: reviewed RAW classes}]: a RAW class listed for an
// axis was already reviewed and rejected for registration on that
// axis, so it no longer raises NOTICE there; the same class on the
// other axis still does.
const NEGATIVE = [
  ["https://www.stackoverflow.com/questions",
   { curl: [], browser: [] }], // 302 -> apex both axes (covered)
  // q-0089: curl-UA nav draws RAW-CHALLENGE through the proxy, but the
  // identical split holds direct (PC home line + VM: curl UA 403
  // challenge, browser UA 200 real page both ways; fresh headless
  // Chrome stuck on the challenge direct AND proxied). No proxied-only
  // differential, so registration was rejected. The reviewed class is
  // curl-axis only: browser-UA nav answers 200 through the proxy
  // (q-0090 3/3), so a browser-axis RAW would be a new fact.
  ["https://www.phoronix.com/",
   { curl: ["RAW-CHALLENGE"], browser: [] }],
  // q-0092: proxied nav draws 403 OTHER on both UA axes, but it is a
  // DataDome captcha (x-datadome: protected, captcha-delivery body,
  // no cf-mitigated), and the identical refusal holds direct
  // (PC home line + VM: both UAs 403 DataDome). Fresh headless Chrome
  // is stuck on the captcha direct (3/3) yet reaches the real page
  // through the proxy (3/3, ~1.62MB DOM), so there is no
  // proxied-only differential and registration was rejected.
  // OTHER raises no NOTICE; a future RAW-* class here still does,
  // which is the re-review trigger.
  ["https://www.nytimes.com/", { curl: [], browser: [] }],
  // q-0094 census (14 large DataDome/Akamai/PX/CF hosts screened by
  // proxied+direct curl both UAs; the 8 answering proxied 200/302 are
  // not controls): the 6 below refuse proxied nav on both UA axes,
  // but the identical refusal class holds direct (PC home line curl
  // both UAs + VM), and fresh-profile headless Chrome is stuck on
  // the captcha/robot/blocked page direct AND proxied (2/2 each).
  // No proxied-stuck + direct-pass differential, so registration
  // was rejected for all 6. Conditional negative, scope =
  // fresh-headless + curl-UA/browser-UA test conditions only: a
  // history-bearing real browser passing direct while proxied
  // stays stuck would void the negative and re-open review.
  // wsj/reuters/etsy = DataDome (401/403), bloomberg/zillow =
  // PerimeterX 403: all OTHER here, a future RAW-* still NOTICEs.
  ["https://www.wsj.com/", { curl: [], browser: [] }],
  ["https://www.reuters.com/", { curl: [], browser: [] }],
  ["https://www.bloomberg.com/", { curl: [], browser: [] }],
  ["https://www.etsy.com/", { curl: [], browser: [] }],
  ["https://www.zillow.com/", { curl: [], browser: [] }],
  // indeed = Cloudflare: browser-UA proxied nav draws RAW-CHALLENGE
  // (reviewed below), curl-UA draws OTHER(403 Blocked); a curl-axis
  // RAW-CHALLENGE would be a new fact and still NOTICEs.
  ["https://www.indeed.com/",
   { curl: [], browser: ["RAW-CHALLENGE"] }],
];
const SANITY = ["https://example.com/"];
// Must never come back EXPLAINED (1 round per axis).
const NEVER_EXPLAINED = [
  ["subresource", "https://sourceforge.net/"],
  ["subresource", "https://codeberg.org/"],
  ["subresource", "https://opendev.org/"],
  ["nav", "https://keepass.sourceforge.io/"], // *.sourceforge.io
];

const BROWSER_UA =
  "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
const HEADERS = {
  // Legacy baseline axis: unchanged from q-0087 so runs stay
  // comparable with the pre-UA-axis record.
  curl: {
    nav: ["-H", "Accept: text/html,application/xhtml+xml",
          "-H", "Sec-Fetch-Dest: document",
          "-H", "Sec-Fetch-Mode: navigate"],
    subresource: ["-H", "Accept: */*", "-H", "Sec-Fetch-Dest: image"],
  },
  // Browser-UA bundle (q-0088 nav shape + Sec-Fetch-User): the axis
  // that draws the challenge class on UA-split hosts.
  browser: {
    nav: ["-A", BROWSER_UA,
          "-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
          "-H", "Sec-Fetch-Dest: document",
          "-H", "Sec-Fetch-Mode: navigate",
          "-H", "Sec-Fetch-Site: none",
          "-H", "Sec-Fetch-User: ?1",
          "-H", "Upgrade-Insecure-Requests: 1"],
    subresource: ["-A", BROWSER_UA,
                  "-H", "Accept: */*", "-H", "Sec-Fetch-Dest: image"],
  },
};

const work = await mkdtemp(join(tmpdir(), "bp-probe-"));
let seq = 0;
async function fetchViaProxy(target, kind, axis) {
  const url = BASE + "/proxy?__proxy_target__=" + encodeURIComponent(target);
  const headFile = join(work, "h" + seq), bodyFile = join(work, "b" + seq);
  seq++;
  // Headers/body/status on separate channels: parsing `curl -i`
  // output can mistake an egress-proxy CONNECT block for a 200.
  const code = await new Promise((resolve) => {
    execFile("curl",
      ["-s", "--compressed", "--max-time", "30", "--connect-timeout", "10",
       "-D", headFile, "-o", bodyFile, "-w", "%{http_code}",
       ...HEADERS[axis][kind], url],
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
let fetches = 0, network = 0;
async function probe(kind, target, axis, rounds, fetchKind = "nav") {
  const rs = [];
  for (let i = 0; i < rounds; i++) {
    const r = await fetchViaProxy(target, fetchKind, axis);
    fetches++;
    const cls = classify(r);
    if (cls === "NETWORK") network++;
    rs.push({ cls, status: r.status, location: r.location,
              cfMitigated: r.cfMitigated, bytes: r.body.length,
              error: r.error });
  }
  const entry = { kind, target, ua: axis, fetchKind, verdict: "info",
                  rounds: rs };
  results.push(entry);
  return entry;
}

// Registered/negative: browser axis carries --rounds, curl axis is
// the 1-round contrast (full --rounds when it is the only axis).
const axisRounds = (axis) =>
  AXES.length === 1 || axis === "browser" ? ROUNDS : 1;

const registeredEntries = [];
for (const [target, expected] of REGISTERED) {
  const perAxis = [];
  for (const axis of AXES)
    perAxis.push({ axis, expected: expected[axis],
                   entry: await probe("registered", target, axis,
                                      axisRounds(axis)) });
  registeredEntries.push(perAxis);
}
for (const [target, reviewed] of NEGATIVE)
  for (const axis of AXES) {
    const entry = await probe("negative", target, axis, axisRounds(axis));
    const classes = entry.rounds.map((x) => x.cls);
    if (classes.some((c) => c.startsWith("EXPLAINED")))
      entry.verdict = "ALERT";
    else if (classes.some((c) => c.startsWith("RAW-") &&
             !reviewed[axis].includes(c))) entry.verdict = "NOTICE";
  }
for (const [fetchKind, target] of NEVER_EXPLAINED)
  for (const axis of AXES) {
    const entry = await probe("never-explained", target, axis, 1, fetchKind);
    if (entry.rounds.some((x) => x.cls.startsWith("EXPLAINED")))
      entry.verdict = "ALERT";
  }
for (const target of SANITY)
  for (const axis of AXES) {
    const entry = await probe("sanity", target, axis, 1);
    if (entry.rounds.some((x) => x.cls !== "OK")) entry.verdict = "FAULT";
  }

// Registered verdicts aggregate across axes: ALERT if any axis drew
// an unexpected class; DORMANT only if no axis drew EXPLAINED (a
// curl-axis non-challenge draw next to a browser-axis EXPLAINED is
// the known UA split, not dormancy).
for (const perAxis of registeredEntries) {
  let alert = false, explained = false;
  for (const { expected, entry } of perAxis) {
    const classes = entry.rounds.map((x) => x.cls);
    if (classes.includes("EXPLAINED")) explained = true;
    if (classes.some((c) => !expected.includes(c) && c !== "NETWORK"))
      alert = true;
    if (classes.includes("EXPLAINED") &&
        classes.some((c) => c.startsWith("RAW-")))
      entry.note = "intermittent";
  }
  const verdict = alert ? "ALERT" : explained ? "ok" : "DORMANT";
  for (const { entry } of perAxis) entry.verdict = verdict;
}
await rm(work, { recursive: true, force: true });

let alerts = 0, notices = 0, faults = 0;
for (const entry of results) {
  // Count a registered host once, not once per axis.
  if (entry.kind === "registered" && entry.ua !== AXES[0]) continue;
  if (entry.verdict === "ALERT") alerts++;
  if (entry.verdict === "NOTICE") notices++;
  if (entry.verdict === "FAULT") faults++;
}
if (fetches && network === fetches) faults++;
const exit = faults ? 2 : alerts ? 1 : notices ? 3 : 0;
if (JSON_OUT) console.log(JSON.stringify(
  { probeVersion: 2, base: BASE, rounds: ROUNDS, ua: AXES,
    at: new Date().toISOString(),
    alerts, notices, faults, exit, results }, null, 2));
else {
  for (const entry of results) {
    const summary = entry.rounds.map((x) =>
      x.cls + "(" + (x.status || "ERR") + ")" +
      (x.location ? "->" + x.location.slice(0, 70) : "")).join(" ");
    console.log(entry.verdict.padEnd(8) + entry.kind.padEnd(16) +
      entry.ua.padEnd(8) +
      (entry.fetchKind === "nav" ? "" : entry.fetchKind + " ") +
      entry.target + "  " + summary +
      (entry.note ? "  [" + entry.note + "]" : ""));
  }
  console.log(`\nalerts=${alerts} notices=${notices} faults=${faults} exit=${exit}`);
}
process.exit(exit);
