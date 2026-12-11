// Pure helpers before bpEscapeHtml (q-bunproxy-promo-0103):
// bpPathHash / bpDirFromBValue / bpAllBaseDirs / bpIsChallengePath.
// These name cookies (bp_b_/bp_p_) and pick 404-retry candidate
// dirs, so a silent change breaks existing cookies / retry order
// in production with no error anywhere. Frozen vectors, not a
// recomputed algorithm: any hash change must visit this file.
// Run: node test/pure-helpers.test.mjs
import { loadWorkerFns } from "./_grab.mjs";
const { src, bpPathHash, bpDirFromBValue, bpAllBaseDirs, bpIsChallengePath,
  bpIsTagHost, bpIsGatewayPath, bpAssetRootDirs } = loadWorkerFns();

let pass = 0, total = 0;
function eq(name, got, exp) {
  total++;
  const ok = JSON.stringify(got) === JSON.stringify(exp);
  if (ok) pass++;
  console.log(ok ? "PASS" : "FAIL", name, ok ? "" : `exp ${JSON.stringify(exp)} got ${JSON.stringify(got)}`);
}

// --- bpPathHash: FNV-1a 32, 8-char zero-padded hex ---
const vectors = [
  ["", "811c9dc5"], // offset basis
  ["/", "2a0c975e"],
  ["https://example.com", "6fbc04d3"], // origin form (bp_b_ key)
  ["/bk", "00b419cd"], // leading-zero padding
  ["/p750", "00074fd2"], // two leading zeros
  ["é", "6c0b6c44"], // UTF-16 code-unit iteration
  ["\u{1F600}", "cb31c4b8"], // surrogate pair, two code units
];
for (const [input, exp] of vectors) eq(`bpPathHash(${JSON.stringify(input)})`, bpPathHash(input), exp);

// Worker/client agreement: CLIENT_SCRIPT carries an indented second
// copy for the client-side bp_p_ cookie. Divergence = the worker
// never finds the client's cookie, silently. Compare outputs, not
// text (whitespace/param renames are not divergence).
{
  const marker = src.indexOf("var CLIENT_SCRIPT");
  const def = marker < 0 ? -1 : src.indexOf("function bpPathHash(", marker);
  let clientHash = null;
  if (def >= 0) {
    let depth = 0, end = -1;
    for (let k = src.indexOf("{", def); k < src.length; k++) {
      if (src[k] === "{") depth++;
      else if (src[k] === "}" && --depth === 0) { end = k + 1; break; }
    }
    if (end > 0) clientHash = new Function(src.slice(def, end) + "; return bpPathHash;")();
  }
  eq("client bpPathHash copy found in CLIENT_SCRIPT", typeof clientHash, "function");
  if (clientHash)
    eq("client bpPathHash agrees on vectors",
      vectors.map(([input]) => clientHash(input)), vectors.map(([, exp]) => exp));
}

// --- bpDirFromBValue: "<epoch_ms>.<encodeURIComponent(dir)>" ---
const DIR = "https://example.com/app/";
eq("13-digit ts stripped + decoded", bpDirFromBValue("1735689600000." + encodeURIComponent(DIR)), DIR);
eq("10-digit ts stripped", bpDirFromBValue("1735689600." + encodeURIComponent(DIR)), DIR);
eq("legacy no-prefix passes through", bpDirFromBValue(encodeURIComponent(DIR)), DIR);
// 9 digits is below the \d{10,} threshold in both this function and
// bpAllBaseDirs' ts parse; pinning guards that cross-function
// consistency (pre-2001 epoch-ms never occurs in real cookies).
eq("9-digit prefix not stripped", bpDirFromBValue("735689600." + encodeURIComponent(DIR)),
  "735689600." + DIR);

// --- bpAllBaseDirs: retry candidates from bp_b_<8hex> cookies ---
let seq = 0;
const b = (ts, dir) => `bp_b_${(++seq).toString(16).padStart(8, "0")}=${ts ? ts + "." : ""}${encodeURIComponent(dir)}`;
const A = "https://a.example/app/", B = "https://b.example/app/", C = "https://c.example/app/";

eq("empty header", bpAllBaseDirs(""), []);
eq("sort newest first", bpAllBaseDirs([b(1000000000000, A), b(3000000000000, B), b(2000000000000, C)].join("; ")), [B, C, A]);
eq("legacy (ts=0) sorts last, header order kept",
  bpAllBaseDirs([b(0, A), b(1000000000000, B), b(0, C)].join("; ")), [B, A, C]);
// Dedupe keeps max ts but the FIRST index: A@5, B@10, A@10 -> A
// ties B on ts and wins on first-seen idx.
eq("dedupe max-ts, first idx retained",
  bpAllBaseDirs([b(5000000000, A), b(10000000000, B), b(10000000000, A)].join("; ")), [A, B]);
eq("dedupe older repeat does not demote",
  bpAllBaseDirs([b(10000000000, A), b(5000000000, A), b(7000000000, B)].join("; ")), [A, B]);
// Cap 10 keeps the newest, not first-seen (cookie order is not
// recency; q-bunproxy-promo-0064).
{
  const dirs = Array.from({ length: 12 }, (_, k) => `https://h${k}.example/`);
  const header = dirs.map((d, k) => b(1000000000000 + k, d)).join("; ");
  eq("cap 10 keeps newest", bpAllBaseDirs(header), dirs.slice(2).reverse());
}
eq("invalid URL / malformed % skipped, valid kept",
  bpAllBaseDirs([b(3000000000000, "not a url"), "bp_b_0000000f=2000000000000.%E0%A4%A", b(1000000000000, A)].join("; ")), [A]);
eq("non-bp_b and wrong-length hash names ignored",
  bpAllBaseDirs([`bp_base=${encodeURIComponent(B)}`, `bp_b_1234567=3000000000000.${encodeURIComponent(B)}`,
    `bp_b_123456789=3000000000000.${encodeURIComponent(C)}`, b(1000000000000, A)].join("; ")), [A]);

// --- bpIsChallengePath ---
for (const p of ["/.within.website/x", "/.internal/x", "/cdn-cgi/challenge-platform/x"])
  eq(`challenge ${p}`, bpIsChallengePath(p), true);
for (const p of ["/.within.website", "/.internal", "/cdn-cgi/challenge-platform",
  "/foo/.internal/x", "/.within.website.evil/x", "/.INTERNAL/x", "/app/"])
  eq(`not challenge ${p}`, bpIsChallengePath(p), false);

// --- bpIsTagHost: asset-dir learning denylist (q-0105) ---
for (const h of ["www.googletagmanager.com", "googletagmanager.com",
  "www.google-analytics.com", "lptag.liveperson.net", "lpcdn.lpsnmedia.net",
  "googleads.g.doubleclick.net", "connect.facebook.net", "static.hotjar.com"])
  eq(`tag host ${h}`, bpIsTagHost(h), true);
for (const h of ["github.githubassets.com", "www.united.com",
  "googletagmanager.com.evil.example", "notgoogletagmanager.com",
  "liveperson.net.evil.example", ""])
  eq(`not tag host ${h}`, bpIsTagHost(h), false);
// Client DOM-learn mirror regex must carry the same host list.
eq("client tag-host mirror present in src",
  src.includes("googletagmanager\\\\.com|google-analytics\\\\.com"), true);

// --- bpIsGatewayPath: own tag-gateway collect/tag (q-0105) ---
for (const p of ["/k7x2/ga/g/c", "/k7x2/gtag/js", "/abc/ga/g/c"])
  eq(`gateway ${p}`, bpIsGatewayPath(p), true);
for (const p of ["/ga/g/c", "/k7x2/ga/g/c/extra", "/foo/bar/ga/g/c",
  "/3490.7135ccbcad5bb8235231.chunk.js", "/k7x2/gtag/js/extra", "/"])
  eq(`not gateway ${p}`, bpIsGatewayPath(p), false);
eq("client gateway mirror present in src",
  src.includes("ga\\\\/g\\\\/c|gtag\\\\/js"), true);

// --- bpAssetRootDirs: 404 retry origin roots (q-0105) ---
eq("referer page root first, then target root",
  bpAssetRootDirs("https://www.united.com/", "https://www.googletagmanager.com",
    "https://www.united.com/", true),
  ["https://www.united.com/", "https://www.googletagmanager.com/"]);
eq("bp_page root only when hashed",
  bpAssetRootDirs("", "https://cdn.example", "https://page.example/app/", true),
  ["https://cdn.example/", "https://page.example/"]);
eq("bp_page root withheld when not hashed",
  bpAssetRootDirs("", "https://cdn.example", "https://page.example/app/", false),
  ["https://cdn.example/"]);
eq("deduped, invalid skipped",
  bpAssetRootDirs("https://a.example/x", "https://a.example", "not a url", true),
  ["https://a.example/"]);
eq("all empty", bpAssetRootDirs("", "", "", true), []);

console.log(pass + "/" + total);
if (pass !== total) process.exit(1);
