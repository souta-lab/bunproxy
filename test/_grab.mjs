// Shared string-grab harness for worker-internal functions.
// src/index.js is a built bundle with no importable internals, so
// tests slice the bpPathHash..bpBridgeSetCookies chunk (the pure
// helpers before bpEscapeHtml joined in q-bunproxy-promo-0103;
// the bp_c_ bridge helpers after the old bpB64UrlEncode end anchor
// joined in q-bunproxy-promo-0106 -- bpBridgeSetCookies itself is
// the new excluded end anchor)
// and eval it with a CONFIG stub. Every assumption of that slice
// is asserted loudly here (q-bunproxy-promo-0099, pi audit
// q-0097; q-0101):
// line-start anchors occurring exactly once in the whole src (a
// later same-name redefinition would win in production via
// hoisting), each required function defined exactly once inside
// the chunk, CONFIG references exactly equal to the expected keys,
// stub values extracted from src CONFIG (no duplicated literals),
// no reference from the chunk to a top-level name defined outside
// it, and typeof checks after eval.
// Not covered, deliberately: indirect references (globalThis[...],
// eval), destructured/multi-declarator top-level definitions, and
// helpers defined inside a function body. A chunk comment, string,
// property name, or local that happens to spell an outside
// top-level name also fails loudly -- reword/rename, or extend the
// grab; that visit is the point.
import fs from "node:fs";

const REQUIRED = [
  "bpPathHash",
  "bpDirFromBValue",
  "bpAllBaseDirs",
  "bpIsChallengePath",
  "bpIsTagHost",
  "bpIsGatewayPath",
  "bpRootReloadTarget",
  "bpAssetRootDirs",
  "bpEscapeHtml",
  "bpIsHtmlNavigation",
  "bpReadBodyUpTo",
  "bpDeniedPage",
  "bpUpstream52xPage",
  "bpUpstreamDeniedPage",
  "bpB64UrlEncode",
  "bpB64UrlDecode",
  "bpOriginHash",
  "bpCookiePathHash",
  "bpDefaultCookiePath",
];
// Key names only; values are extracted from src CONFIG below so a
// src value change is followed, not silently tested against a
// stale copy (q-bunproxy-promo-0101).
const CONFIG_KEYS = ["PARAM_BPV", "PARAM_TARGET", "PARAM_FALLBACK"];

function fail(msg) {
  throw new Error("_grab: " + msg);
}
function count(re, s) {
  return [...s.matchAll(re)].length;
}

// Extract CONFIG_KEYS values from the src `var CONFIG = { ... };`
// literal. Format changes (single quotes, expressions, trailing
// comments, duplicate keys, a second CONFIG definition) fail
// loudly: visiting this harness is then required, by design.
function extractConfig(src) {
  if (count(/^(?:var|let|const) CONFIG\b/gm, src) !== 1 || /^CONFIG =/m.test(src))
    fail("CONFIG must be defined exactly once at line start in src");
  const starts = [...src.matchAll(/^var CONFIG = \{$/gm)];
  if (starts.length !== 1) fail(`CONFIG anchor: ${starts.length} in src, want 1`);
  const rest = src.slice(starts[0].index);
  const end = rest.match(/^\};$/m);
  if (!end) fail("CONFIG block has no line-start }; terminator");
  const block = rest.slice(0, end.index);
  const config = {};
  for (const key of CONFIG_KEYS) {
    const hits = [...block.matchAll(new RegExp(`^  ${key}: ("(?:[^"\\\\]|\\\\.)*"),?$`, "gm"))];
    if (hits.length !== 1)
      fail(`CONFIG.${key}: ${hits.length} string-literal definitions in src CONFIG block, want 1`);
    config[key] = JSON.parse(hits[0][1]);
    if (!config[key]) fail(`CONFIG.${key} is empty in src; leak checks would be vacuous`);
  }
  if (new Set(Object.values(config)).size !== CONFIG_KEYS.length)
    fail(`CONFIG values not distinct: ${JSON.stringify(config)}`);
  return config;
}

export function loadWorkerFns() {
  const src = fs.readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  const config = extractConfig(src);
  // bpPathHash also exists indented inside the CLIENT_SCRIPT
  // template literal (client copy, output-equivalence tested in
  // pure-helpers.test.mjs); line-start uniqueness is what counts
  // here, and dedenting that copy would fail loudly, by design.
  const startRe = /^function bpPathHash\(/gm;
  const endRe = /^function bpBridgeSetCookies\(/gm;
  const starts = [...src.matchAll(startRe)];
  const ends = [...src.matchAll(endRe)];
  if (starts.length !== 1) fail(`anchor bpPathHash: ${starts.length} line-start definitions in src, want 1`);
  if (ends.length !== 1) fail(`anchor bpBridgeSetCookies: ${ends.length} line-start definitions in src, want 1`);
  const i = starts[0].index, j = ends[0].index;
  if (!(j > i)) fail(`anchor order reversed: bpPathHash@${i} bpBridgeSetCookies@${j}`);
  const chunk = src.slice(i, j);
  for (const name of REQUIRED) {
    const n = count(new RegExp(`^(?:async )?function ${name}\\(`, "gm"), chunk);
    if (n !== 1) fail(`required ${name}: ${n} line-start definitions in chunk, want 1`);
    const total = count(new RegExp(`^(?:async )?function ${name}\\(`, "gm"), src);
    if (total !== 1) fail(`required ${name}: ${total} line-start definitions in src, want 1 (redefinition would win in prod)`);
  }
  // Chunk-external helper references (q-bunproxy-promo-0101): any
  // top-level name defined outside the chunk (CONFIG excepted, it
  // is stubbed) that the chunk mentions would be a ReferenceError
  // in eval but resolve in production -- and only on branches the
  // tests exercise would that surface. Names defined inside the
  // chunk are exempt. Derived from src definitions, not from a
  // naming convention: non-bp helpers (isBlockedTarget, UrlManager)
  // are caught too.
  const outside = new Set();
  for (const m of src.matchAll(/^(?:async )?function ([A-Za-z_$][\w$]*)\(|^(?:var|let|const) ([A-Za-z_$][\w$]*)\b|^class ([A-Za-z_$][\w$]*)\b/gm)) {
    if (m.index >= i && m.index < j) continue;
    outside.add(m[1] || m[2] || m[3]);
  }
  outside.delete("CONFIG");
  const leaked = [...new Set([...chunk.matchAll(/[A-Za-z_$][\w$]*/g)].map((m) => m[0]))]
    .filter((name) => outside.has(name)).sort();
  if (leaked.length)
    fail(`chunk references top-level names defined outside it: [${leaked}]; move the definition into the chunk, extend the grab, or reword the mention`);
  if (/CONFIG\[|= CONFIG\b/.test(chunk)) fail("chunk accesses CONFIG via bracket/destructure; key-set assert cannot see it");
  const used = [...new Set([...chunk.matchAll(/CONFIG\.([A-Z_]+)/g)].map((m) => m[1]))].sort();
  const stubKeys = [...CONFIG_KEYS].sort();
  if (used.join(",") !== stubKeys.join(","))
    fail(`CONFIG keys used in chunk [${used}] != expected keys [${stubKeys}]; update CONFIG_KEYS in test/_grab.mjs`);
  const code = `const CONFIG=${JSON.stringify(config)};\n` + chunk;
  const fns = new Function(code + `; return {${REQUIRED.join(",")}};`)();
  for (const name of REQUIRED)
    if (typeof fns[name] !== "function") fail(`${name} is ${typeof fns[name]}, want function`);
  const smoke = fns.bpEscapeHtml(`<a href="x">&'`);
  if (smoke !== "&lt;a href=&quot;x&quot;&gt;&amp;&#39;")
    fail(`bpEscapeHtml smoke: got ${JSON.stringify(smoke)}`);
  return { src, config, ...fns };
}
