// Pure helpers before bpEscapeHtml (q-bunproxy-promo-0103):
// bpPathHash / bpDirFromBValue / bpAllBaseDirs / bpIsChallengePath.
// These name cookies (bp_b_/bp_p_) and pick 404-retry candidate
// dirs, so a silent change breaks existing cookies / retry order
// in production with no error anywhere. Frozen vectors, not a
// recomputed algorithm: any hash change must visit this file.
// Run: node test/pure-helpers.test.mjs
import { loadWorkerFns } from "./_grab.mjs";
const { src, bpPathHash, bpDirFromBValue, bpAllBaseDirs, bpIsChallengePath,
  bpIsTagHost, bpIsGatewayPath, bpRootReloadTarget, bpAssetRootDirs,
  bpB64UrlEncode, bpB64UrlDecode, bpOriginHash, bpCookiePathHash,
  bpDefaultCookiePath } = loadWorkerFns();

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

// --- bpRootReloadTarget: root reload recovery (q-0107) ---
// Only a same-origin navigation carrying the bp_root marker may
// recover; typed ("none") / external ("cross-site") arrivals and
// non-navigations must fall through to the landing page.
{
  const H = (o) => ({ get: (k) => (k in o ? o[k] : null) });
  const NAV = { "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin", "Cookie": "bp_root=https%3A%2F%2Fwww.united.com" };
  eq("root reload recovered", bpRootReloadTarget("GET", "https://bunproxy.example/", H(NAV)), "https://www.united.com/");
  eq("root reload keeps upstream search", bpRootReloadTarget("GET", "https://bunproxy.example/?lang=en", H(NAV)), "https://www.united.com/?lang=en");
  eq("typed nav stays landing", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Sec-Fetch-Site": "none" })), "");
  eq("external link stays landing", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Sec-Fetch-Site": "cross-site" })), "");
  eq("no marker stays landing", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_page=x" })), "");
  eq("fetch is not a navigation", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors" })), "");
  eq("iframe embedding never recovers", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Sec-Fetch-Dest": "iframe" })), "");
  eq("empty target param still blocks", bpRootReloadTarget("GET", "https://bunproxy.example/?__proxy_target__=", H(NAV)), "");
  eq("bpv param is not forwarded upstream", bpRootReloadTarget("GET", "https://bunproxy.example/?bpv=bp1&lang=en", H(NAV)), "https://www.united.com/?lang=en");
  eq("POST never recovers", bpRootReloadTarget("POST", "https://bunproxy.example/", H(NAV)), "");
  eq("explicit target param wins", bpRootReloadTarget("GET", "https://bunproxy.example/?__proxy_target__=https%3A%2F%2Fx.example%2F", H(NAV)), "");
  eq("non-root path untouched", bpRootReloadTarget("GET", "https://bunproxy.example/en/us", H(NAV)), "");
  eq("garbage marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=:::" })), "");
  eq("marker among other cookies", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "a=1; bp_root=https%3A%2F%2Fexample.com; b=2" })), "https://example.com/");
  // q-0108: planted self/private markers never recover.
  eq("self-host marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=https%3A%2F%2Fbunproxy.example" })), "");
  eq("loopback marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=http%3A%2F%2F127.0.0.1%3A8787" })), "");
  eq("link-local marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=http%3A%2F%2F169.254.169.254" })), "");
  eq("private 192.168 marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=http%3A%2F%2F192.168.1.1" })), "");
  eq("private 172.16 marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=http%3A%2F%2F172.20.0.5" })), "");
  eq("public 172.32 marker allowed", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=https%3A%2F%2F172.32.0.5" })), "https://172.32.0.5/");
  eq("dot-local marker rejected", bpRootReloadTarget("GET", "https://bunproxy.example/", H({ ...NAV, "Cookie": "bp_root=http%3A%2F%2Fnas.local" })), "");
  eq("client bp_root marker has TTL", src.includes("Max-Age=28800"), true);
  eq("client one-shot root reload armed", src.includes('sessionStorage.setItem("bp_root_boot", "1")'), true);
  eq("client one-shot root reload fires once", src.includes('sessionStorage.getItem("bp_root_reloaded")'), true);
  // Client-side mirrors: virtual URL for a root target and the
  // marker writer must both be present in the client script.
  eq("client bpVirtualUrl has no root exclusion",
    src.includes('if (t.pathname === "/") return "";'), false);
  eq("client bp_root marker present in src", src.includes('"bp_root=" + encodeURIComponent(t.origin)'), true);
}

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

// --- bp_c_ bridge helpers after the old chunk end (q-0106) ---
// These spell the on-the-wire bridge cookie name
// bp_c_<bpOriginHash>_<bpB64UrlEncode(name)>[~<bpCookiePathHash>].
// A silent salt/alphabet/padding change orphans every bridge
// cookie already in browsers (Anubis/PoW re-loops, no error
// anywhere), so literals are frozen, never recomputed.
// bpB64UrlEncode: URL-safe alphabet, padding stripped, UTF-8.
for (const [input, exp] of [
  ["", ""],
  [">>>", "Pj4-"], // '+' -> '-'
  ["???", "Pz8_"], // '/' -> '_'
  ["\u00ff\u00fe", "w7_Dvg"], // both substitutions in one value
  ["f", "Zg"], // '==' stripped
  ["fo", "Zm8"], // '=' stripped
  ["\u00e9", "w6k"], // UTF-8 bytes, not Latin-1
  ["\u{1F600}", "8J-YgA"], // surrogate pair via TextEncoder
]) eq(`bpB64UrlEncode(${JSON.stringify(input)})`, bpB64UrlEncode(input), exp);
// Decode round-trips the stored form (unpadded input re-padded).
eq("bpB64UrlDecode round-trips",
  [">>>", "???", "f", "fo", "\u00e9", "\u{1F600}", "__Host-id", "a=b;c"]
    .map((x) => bpB64UrlDecode(bpB64UrlEncode(x))),
  [">>>", "???", "f", "fo", "\u00e9", "\u{1F600}", "__Host-id", "a=b;c"]);
// Invalid input throws; bpRealCookiePairs' catch{} skipping the
// cookie is the contract built on that throw. Assert throw only,
// not the error class/message.
for (const bad of ["!", "a"]) {
  let threw = false;
  try { bpB64UrlDecode(bad); } catch { threw = true; }
  eq(`bpB64UrlDecode(${JSON.stringify(bad)}) throws`, threw, true);
}
// Hash composition: bpPathHash(x) + bpPathHash(x + salt), the salt
// is the only thing separating the two namespaces.
eq("bpOriginHash(example)", bpOriginHash("https://example.com"), "6fbc04d3c2f4ec1c");
eq("bpOriginHash(github)", bpOriginHash("https://github.com"), "aec1ed8ad45eb37b");
eq("bpCookiePathHash(/app)", bpCookiePathHash("/app"), "1481d23589645818");
eq("bpCookiePathHash(/)", bpCookiePathHash("/"), "2a0c975ee00e49e7");
eq("salts separate namespaces on same input",
  bpOriginHash("/app") === bpCookiePathHash("/app"), false);
eq("hash shape is 16 lowercase hex",
  /^[0-9a-f]{16}$/.test(bpOriginHash("https://x.example")) &&
  /^[0-9a-f]{16}$/.test(bpCookiePathHash("/x")), true);
// bpDefaultCookiePath: RFC 6265 default-path (directory of the
// request pathname); feeds the root test in bpBridgeSetCookies.
for (const [input, exp] of [
  ["", "/"], ["abc", "/"], ["/", "/"], ["/a", "/"],
  ["/a/", "/a"], ["/a/b", "/a"], ["/a/b/", "/a/b"],
]) eq(`bpDefaultCookiePath(${JSON.stringify(input)})`, bpDefaultCookiePath(input), exp);

console.log(pass + "/" + total);
if (pass !== total) process.exit(1);
