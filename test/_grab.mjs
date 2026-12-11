// Shared string-grab harness for worker-internal functions.
// src/index.js is a built bundle with no importable internals, so
// tests slice the bpEscapeHtml..bpB64UrlEncode chunk and eval it
// with a CONFIG stub. Every assumption of that slice is asserted
// loudly here (q-bunproxy-promo-0099, pi audit q-0097): line-start
// anchors occurring exactly once in the whole src (a later same-name
// redefinition would win in production via hoisting), each required
// function defined exactly once inside the chunk, CONFIG references
// exactly equal to the stub keys, and typeof checks after eval.
// Not covered, deliberately: a new helper defined outside the chunk
// and referenced only from an unexercised branch -- the tests'
// branch coverage is the guard there, not a static scan.
// Stub values duplicate src CONFIG (PARAM_*); if src values change,
// update them here -- the key-set equality assert forces a visit.
import fs from "node:fs";

const REQUIRED = [
  "bpEscapeHtml",
  "bpIsHtmlNavigation",
  "bpReadBodyUpTo",
  "bpDeniedPage",
  "bpUpstream52xPage",
  "bpUpstreamDeniedPage",
];
const STUB = {
  PARAM_BPV: "bpv",
  PARAM_TARGET: "__proxy_target__",
  PARAM_FALLBACK: "targetUrl",
};

function fail(msg) {
  throw new Error("_grab: " + msg);
}
function count(re, s) {
  return [...s.matchAll(re)].length;
}

export function loadWorkerFns() {
  const src = fs.readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  const startRe = /^function bpEscapeHtml\(/gm;
  const endRe = /^function bpB64UrlEncode\(/gm;
  const starts = [...src.matchAll(startRe)];
  const ends = [...src.matchAll(endRe)];
  if (starts.length !== 1) fail(`anchor bpEscapeHtml: ${starts.length} line-start definitions in src, want 1`);
  if (ends.length !== 1) fail(`anchor bpB64UrlEncode: ${ends.length} line-start definitions in src, want 1`);
  const i = starts[0].index, j = ends[0].index;
  if (!(j > i)) fail(`anchor order reversed: bpEscapeHtml@${i} bpB64UrlEncode@${j}`);
  const chunk = src.slice(i, j);
  for (const name of REQUIRED) {
    const n = count(new RegExp(`^(?:async )?function ${name}\\(`, "gm"), chunk);
    if (n !== 1) fail(`required ${name}: ${n} line-start definitions in chunk, want 1`);
    const total = count(new RegExp(`^(?:async )?function ${name}\\(`, "gm"), src);
    if (total !== 1) fail(`required ${name}: ${total} line-start definitions in src, want 1 (redefinition would win in prod)`);
  }
  if (/CONFIG\[|= CONFIG\b/.test(chunk)) fail("chunk accesses CONFIG via bracket/destructure; key-set assert cannot see it");
  const used = [...new Set([...chunk.matchAll(/CONFIG\.([A-Z_]+)/g)].map((m) => m[1]))].sort();
  const stubKeys = Object.keys(STUB).sort();
  if (used.join(",") !== stubKeys.join(","))
    fail(`CONFIG keys used in chunk [${used}] != stub keys [${stubKeys}]; update STUB in test/_grab.mjs`);
  const code = `const CONFIG=${JSON.stringify(STUB)};\n` + chunk;
  const fns = new Function(code + `; return {${REQUIRED.join(",")}};`)();
  for (const name of REQUIRED)
    if (typeof fns[name] !== "function") fail(`${name} is ${typeof fns[name]}, want function`);
  const smoke = fns.bpEscapeHtml(`<a href="x">&'`);
  if (smoke !== "&lt;a href=&quot;x&quot;&gt;&amp;&#39;")
    fail(`bpEscapeHtml smoke: got ${JSON.stringify(smoke)}`);
  return { src, ...fns };
}
