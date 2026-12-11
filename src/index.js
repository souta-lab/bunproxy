var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.ts
var CONFIG = {
  PARAM_TARGET: "__proxy_target__",
  PARAM_FALLBACK: "targetUrl",
  PARAM_BPV: "bpv",
  HEADER_REQ_COOKIE: "X-Proxy-Cookie",
  HEADER_RES_COOKIE: "X-Proxy-Set-Cookie",
  HEADER_RES_TARGET: "X-Proxy-Target-Url",
  PATH_PROXY: "/proxy",
  PATH_SCRIPT: "/s_override.js",
  // Headers to strictly remove for security/compatibility
  BLOCKED_REQ_HEADERS: ["host", "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "x-forwarded-proto", "x-real-ip"],
  BLOCKED_RES_HEADERS: ["content-security-policy", "content-security-policy-report-only", "clear-site-data", "content-encoding", "content-length", "transfer-encoding", "alt-svc", "strict-transport-security"],
  // Attributes to strip for integrity
  STRIP_ATTRS: ["integrity", "crossorigin"]
};
function bpPathHash(pathname) {
  let h = 0x811c9dc5;
  for (let i = 0; i < pathname.length; i++) {
    h ^= pathname.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return ("0000000" + h.toString(16)).slice(-8);
}
// Every per-origin asset-dir cookie value (q-bunproxy-promo-0060).
// A bare chunk request carries no origin, and another tab's
// navigation can overwrite both bp_page and bp_base, so the one
// bp_b_<target origin> the 404 retry used to consult is the wrong
// site's. The correct dir is still in the jar under its own key;
// enumerate all of them as retry candidates (deduped, capped).
// bp_b value: "<epoch_ms>.<encodeURIComponent(dir)>" (q-bunproxy-promo-0064).
// Cookie header order does not guarantee recency (oldest-first is common),
// so the cap below must keep the newest dirs, not the first-seen ones.
// Legacy values without the timestamp prefix parse as ts=0.
function bpDirFromBValue(raw) {
  return decodeURIComponent(String(raw).replace(/^(\d{10,})\./, ""));
}
function bpAllBaseDirs(cookieHeader) {
  const byDir = new Map();
  let idx = 0;
  for (const m of (cookieHeader || "").matchAll(/(?:^|;\s*)bp_b_[0-9a-f]{8}=([^;]+)/g)) {
    idx++;
    try {
      const tm = m[1].match(/^(\d{10,})\./);
      const ts = tm ? Number(tm[1]) : 0;
      const dir = bpDirFromBValue(m[1]);
      new URL(dir);
      const prev = byDir.get(dir);
      if (!prev || ts > prev.ts) byDir.set(dir, { dir, ts, idx: prev ? prev.idx : idx });
    } catch {}
  }
  return [...byDir.values()]
    .sort((a, b) => b.ts - a.ts || a.idx - b.idx)
    .slice(0, 10)
    .map((e) => e.dir);
}

// Navigation cookie bridge (q-bunproxy-promo-0078): upstream cookies
// used to live only in the client localStorage jar, sent on fetch/XHR
// via X-Proxy-Cookie. Top-level navigations carried none of them, so
// Anubis/go-away PoW gates (pass-challenge is a navigation) saw no
// challenge cookie and errored/looped on every forge (q-0076 fresh
// profile: 0 passed). Mirror every upstream Set-Cookie as a real
// proxy-origin cookie bp_c_<originHash>_<b64url(name)> (Domain
// stripped, Path=/, SameSite=Lax so navigations carry it; Max-Age/
// Expires/HttpOnly preserved, Secure added) and, on the way back,
// forward only the target origin's bridge cookies upstream under
// their original names. The jar path stays for fetch/XHR; bridge
// wins on name clash (it also captures redirect/navigation
// Set-Cookie the jar never sees). Oversized values (>3800B encoded,
// near the per-cookie browser cap) are not bridged; the jar still
// carries them for fetch/XHR.
// Same-name cookies on different upstream Paths must not collide
// in the jar (q-bunproxy-promo-0081, measured q-0079: Path=/, /app
// and /app/deep collapsed to one bridge cookie, last value sent to
// every path, path-scoped deletion killed the shared cookie).
// Path=/ keeps the legacy bridge name (existing cookies migrate
// zero); a non-root Path appends "~<16hex hash of the path>" to
// the bridge name ("~" is a valid cookie-name token char and never
// occurs in b64url, so parsing stays unambiguous). A missing,
// empty or non-"/" Path attribute means the RFC 6265 default-path
// (directory of the request URL), computed before the root test.
// Reconstruction hash-matches the suffix against every path-match
// candidate prefix of the request pathname and forwards only
// matches; on a same-name clash the longest matching path wins,
// mirroring browser send order.
function bpIsChallengePath(pathname) {
  return pathname.startsWith("/.within.website/") ||
    pathname.startsWith("/.internal/") ||
    pathname.startsWith("/cdn-cgi/challenge-platform/");
}
// Tag/analytics/chat hosts never own a page's lazy chunks, so their
// directories must never be learned as the asset dir
// (q-bunproxy-promo-0105): united.com's chunks live at the page
// origin root, but dynamically injected gtm/liveperson scripts
// overwrote bp_base (JS/CSS response learning) and won the client
// DOM-learn vote, so every root chunk was re-rooted under
// googletagmanager.com/gtag/, lptag.liveperson.net/tag/ or
// lpcdn.lpsnmedia.net/... and 404d -- the SPA never rendered
// (q-0102 correction, headless CDP). Suffix match; applied at all
// three learning points (HTML seed, JS/CSS bp_base, client DOM
// learn -- the client copy is an inline regex mirror in proxify).
// A denylist miss is non-fatal: the 404 retry root candidates
// below still rescue hashed chunks.
function bpIsTagHost(hostname) {
  return /(^|\.)(googletagmanager\.com|google-analytics\.com|googlesyndication\.com|doubleclick\.net|liveperson\.net|lpsnmedia\.net|facebook\.net|hotjar\.com)$/.test(hostname || "");
}
// First-party tag-gateway paths on the proxy origin itself
// (q-bunproxy-promo-0105): when the proxy zone runs Cloudflare Tag
// Gateway, the operator's own GA tag is injected into proxied
// pages too and its collect fires same-origin relative
// (/<seg>/ga/g/c). Client proxify must not remap that onto the
// target origin (measured target.com/<seg>/ga/g/c 404, own
// measurement lost, tid leaked to the target), and the Worker
// answers a bare collect 204 when the gateway did not intercept
// it at the edge (same shape as the /cdn-cgi/rum guard). An
// explicit __proxy_target__ to a target's own gateway path still
// forwards -- only the bare same-origin form is exempt. Tradeoff:
// a target whose own collect is same-origin relative (rare;
// first-party transport_url is normally absolute) loses that
// measurement instead of the operator's.
function bpIsGatewayPath(pathname) {
  return /^\/[^/]+\/(ga\/g\/c|gtag\/js)$/.test(pathname || "");
}
// Root-target reload recovery (q-bunproxy-promo-0107): a proxied
// root target (upstream pathname "/") is virtualized to "/" by the
// client guard, which also plants a bp_root=<origin> cookie while
// the current target is a root. A reload of that page arrives as a
// bare GET "/" -- the landing page's own path. Recover the root
// target only for a same-origin navigation (reload / in-app nav:
// Sec-Fetch-Site "same-origin"; a typed URL sends "none" and an
// external link "cross-site", so both keep landing on the landing
// page), with no explicit target params. The landing response
// clears bp_root (and bp_page), so once it itself has been served,
// a landing reload stays on the landing page. headers is a
// Headers-like with .get(); url is the request URL string.
function bpRootReloadTarget(method, url, headers) {
  try {
    if (method !== "GET") return "";
    const u = new URL(url);
    if (u.pathname !== "/") return "";
    if (u.searchParams.has("__proxy_target__") ||
        u.searchParams.has("targetUrl")) return "";
    // Top-level document navigations only: an iframe embedding "/"
    // (Dest "iframe", Mode "navigate") or a fetch (Dest "empty")
    // must never be recovered (pi review q-0107).
    if (headers.get("Sec-Fetch-Dest") !== "document") return "";
    const mode = headers.get("Sec-Fetch-Mode");
    if (mode && mode !== "navigate") return "";
    if (headers.get("Sec-Fetch-Site") !== "same-origin") return "";
    const m = (headers.get("Cookie") || "").match(/(?:^|;\s*)bp_root=([^;]+)/);
    if (!m) return "";
    const origin = new URL(decodeURIComponent(m[1])).origin;
    if (!/^https?:$/.test(new URL(origin).protocol)) return "";
    // Defense in depth (pi review q-0107 P1, disposed q-0108): the
    // marker is JS-clobberable by any proxied page, so never recover
    // to this Worker's own host or to a private/loopback/link-local
    // origin planted in bp_root.
    const mh = new URL(origin).hostname.toLowerCase();
    if (mh === u.hostname.toLowerCase()) return "";
    if (mh === "localhost" || mh.endsWith(".local") || mh.endsWith(".internal")) return "";
    const ip4 = mh.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ip4) {
      const a = +ip4[1], b = +ip4[2];
      if (a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
          (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224) return "";
    }
    if (mh === "::1" || mh.startsWith("fe8") || mh.startsWith("fe9") ||
        mh.startsWith("fea") || mh.startsWith("feb") ||
        mh.startsWith("fc") || mh.startsWith("fd")) return "";
    const params = new URLSearchParams(u.search);
    params.delete("bpv");
    const qs = params.toString();
    return origin + "/" + (qs ? "?" + qs : "");
  } catch {
    return "";
  }
}
// Origin-root candidates for the asset 404 retry
// (q-bunproxy-promo-0105): a chunk client-proxify already
// re-rooted under a poisoned assetDir arrives with a wrong target
// origin, and the Referer target's directory is the page root --
// which the retry used to exclude -- so nobody ever tried the
// page origin root where united.com chunks actually live.
// Referer target origin first (script-element chunk loads carry
// the document as Referer), then the target's own origin root
// (assetDir was a wrong subdir of the right origin), then --
// hashed basenames only, bp_page can be another tab's page --
// the bp_page origin root. Ordering against the learned-dir
// candidates is the caller's: hashed names are fingerprints and
// go first; generic names (main.js) could collide with a
// different root file, so they go after the learned dirs.
function bpAssetRootDirs(refTarget, targetOrigin, bpPage, hashed) {
  const dirs = [];
  const add = (u) => {
    try {
      const d = new URL(u).origin + "/";
      if (!dirs.includes(d)) dirs.push(d);
    } catch {}
  };
  if (refTarget) add(refTarget);
  if (targetOrigin) add(targetOrigin);
  if (hashed && bpPage) add(bpPage);
  return dirs;
}
// Upstream refusal explanation (q-bunproxy-promo-0077, generalized to
// a host table in q-0080): only hosts with measured differential
// evidence are registered -- codeberg.org answers every Worker-egress
// request 403 text/plain "Access denied." while direct requests
// answer 200 (census74/80: 61 hosts, codeberg the only exact match),
// and opendev.org answers Worker egress with an Anubis deny page
// (200 text/html, stable error code, no PoW; q-0076/78/79/80), and
// sourceforge.net (+www/downloads, q-0085; sourceforge.io apex,
// q-0086)/stackoverflow.com answer
// proxied navigations with a Cloudflare challenge that cannot
// complete through the proxy while direct navigations answer 200
// (q-0083/q-0085 fresh-profile measurement; phoronix/nytimes
// answered 200 proxied and stay unregistered). The
// fixed text alone has no discriminating power (auth walls, geo/legal
// and account-state 403s use the same words), so any-host
// generalization was rejected: registration requires the same
// differential evidence. For HTML navigations only, replace the exact
// refusal with an explanation + direct link, keeping the upstream
// status so nothing mistakes it for the real page. Subresources,
// non-GET, other hosts/ports and any other body pass through
// untouched (fail-open). Fresh headers only: upstream
// Set-Cookie/ETag/Location must not ride onto the synthetic page, and
// no-store+Vary keeps it from alternating with the raw refusal under
// one proxy URL in any cache. (pi critique adopted.)
function bpEscapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function bpIsHtmlNavigation(req) {
  const dest = req.headers.get("Sec-Fetch-Dest");
  const mode = req.headers.get("Sec-Fetch-Mode");
  if (dest) {
    if (dest === "document") return !mode || mode === "navigate";
    return dest === "iframe";
  }
  if (mode) return mode === "navigate";
  // No Sec-Fetch at all (curl, older clients): explicit text/html
  // with q>0 is the navigation signal. */*, xhtml-only and
  // text/html;q=0 (explicit refusal) stay out.
  for (const part of (req.headers.get("Accept") || "").split(",")) {
    const [type, ...params] = part.split(";").map((x) => x.trim().toLowerCase());
    if (type !== "text/html") continue;
    const q = params.find((x) => x.startsWith("q="));
    if (!q || Number(q.slice(2)) > 0) return true;
  }
  return false;
}
// Bounded clone read: body string, or null on overflow/read failure
// (a failed read must never break the original response).
async function bpReadBodyUpTo(res, limit) {
  const cl = Number(res.headers.get("Content-Length"));
  if (Number.isFinite(cl) && cl > limit) return null;
  let body = "";
  try {
    const reader = res.clone().body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      body += new TextDecoder().decode(value);
      if (body.length > limit) { reader.cancel().catch(() => {}); return null; }
    }
  } catch { return null; }
  return body;
}
function bpDeniedPage(tu, status, title, observation) {
  tu.searchParams.delete(CONFIG.PARAM_BPV);
  tu.searchParams.delete(CONFIG.PARAM_TARGET);
  tu.searchParams.delete(CONFIG.PARAM_FALLBACK);
  tu.username = ""; tu.password = "";
  const direct = bpEscapeHtml(tu.href);
  // Display origin+path only: query/fragment may carry tokens.
  const shown = bpEscapeHtml(tu.origin + tu.pathname);
  const html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
    "<title>" + title + "</title>" +
    "<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:38rem;padding:0 1rem;line-height:1.6}" +
    "code{word-break:break-all}</style></head><body>" +
    "<h1>" + title + "</h1>" +
    "<p>" + observation +
    " BunProxy cannot fetch this page for you; opening it directly may work:</p>" +
    "<p><a href=\"" + direct + "\" target=\"_top\" rel=\"noopener noreferrer\">Open it directly on " +
    bpEscapeHtml(tu.hostname) + "</a></p>" +
    "<p><code>" + shown + "</code></p>" +
    "</body></html>";
  return new Response(html, { status, headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "private, no-store",
    "CDN-Cache-Control": "no-store",
    "Vary": "Sec-Fetch-Dest, Sec-Fetch-Mode, Accept",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
  }});
}
// Upstream 52x conversion (q-bunproxy-promo-0095, measured 2026-12-11):
// Akamai hosts (wapo/united/bestbuy) drop the connection for curl /
// python-requests user agents from Worker egress; the Cloudflare
// subrequest layer synthesizes a 520 response whose error page names
// THIS zone (s0u7a.net), and rewriteHtml then served it as if it were
// the target page (boot script injected, /cdn-cgi links proxified
// against the target). Browser user agents answered 200 18/18 in the
// same matrix, so real-browser impact was nil; the defect is the
// misleading presentation, plus transient resets for real browsers
// hitting the same class. 520-527 is Cloudflare-proprietary, never a
// target application's own status semantics, so a 52x becomes an honest 502 (original code kept in the body).
// No retry: the measured drop is deterministic per UA (2 rounds,
// every variant), and retrying 524 would double the timeout wall
// clock (pi audit q-0095).
function bpUpstream52xPage(req, res, targetUrl) {
  if (res.status < 520 || res.status > 527) return null;
  let tu;
  try { tu = new URL(targetUrl); } catch { return null; }
  if (req.method === "GET" && bpIsHtmlNavigation(req)) {
    return bpDeniedPage(tu, 502,
      "Could not reach " + tu.hostname,
      "The connection to <strong>" + bpEscapeHtml(tu.hostname) +
      "</strong> failed or was reset upstream (Cloudflare error " +
      res.status + ").");
  }
  return new Response(
    req.method === "HEAD" ? null :
    "Proxy Error: upstream connection failed (Cloudflare error " + res.status + ")",
    { status: 502, headers: { "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" } });
}
async function bpUpstreamDeniedPage(req, res, targetUrl) {
  if (req.method !== "GET") return null;
  let tu;
  try { tu = new URL(targetUrl); } catch { return null; }
  if (tu.port) return null;
  if (tu.protocol !== "https:" && tu.protocol !== "http:") return null;
  if (!bpIsHtmlNavigation(req)) return null;
  const ct = (res.headers.get("Content-Type") || "").toLowerCase();
  // Trailing dot is the same host in FQDN form, not a new registry
  // entry (q-0099): strip one dot before exact-match. Conversion
  // still requires each branch's full measured criteria, so only a
  // real denial/challenge response converts. tu stays unmodified
  // for the direct link; a double dot remains unmatched.
  const host = tu.hostname.endsWith(".") ? tu.hostname.slice(0, -1) : tu.hostname;
  if (host === "codeberg.org") {
    if (res.status !== 403 || !ct.startsWith("text/plain")) return null;
    if (await bpReadBodyUpTo(res, 14) !== "Access denied.") return null;
    return bpDeniedPage(tu, 403, "Codeberg refused this proxied request",
      "Through BunProxy, codeberg.org returned <strong>403 Access denied.</strong>");
  }
  if (host === "sourceforge.net" ||
      host === "www.sourceforge.net" ||
      host === "downloads.sourceforge.net" ||
      host === "sourceforge.io" ||
      host === "stackoverflow.com") {
    // Cloudflare managed challenge that cannot complete through the
    // proxy (q-0083, fresh-profile Brave: proxied navigation stuck
    // on "Just a moment..." 35s+, challenge-platform script itself
    // 403; direct navigation answers 200, stackoverflow after its
    // own 403 challenge hop). phoronix/nytimes answered 200 proxied
    // in the same run, so they are NOT registered: a passable
    // challenge must not be replaced. q-0085: www.sourceforge.net
    // issues the same stuck challenge on its own host (fresh-profile
    // proxied 35s stuck, direct 200 via apex), and
    // downloads.sourceforge.net does too for some clients (curl nav
    // 16/16 root+file 403 challenge; its challenge-platform script
    // itself answers 403 through the proxy, so it cannot complete),
    // while fresh-profile Brave draws redirect to sourceforge.net
    // first and are covered by the apex entry -- registration here
    // only fires on an actual challenge response, so the redirect
    // path is unchanged. q-0086: sourceforge.io apex issues the
    // same challenge for curl-class clients (nav 403 challenge,
    // challenge script itself 403 through the proxy; direct 200,
    // browser draws redirect to sourceforge.net and is covered by
    // the apex entry). Only the apex is registered:
    // *.sourceforge.io is a user-owned suffix (project subdomains
    // redirect to their own sites; no browser differential), and
    // *.dl.sourceforge.net mirrors never issue a challenge
    // (unsigned URLs 301 to downloads, signed files 200 through),
    // so neither is registered. www.stackoverflow.com only 302s to the
    // apex (curl 6/6, browser covered by apex entry) and stays
    // unregistered. Require the cf-mitigated
    // header AND the challenge-platform body marker (the
    // "Just a moment..." title is locale/decoration-fragile and
    // adds no discrimination on top; pi audit q-0083). Anything
    // else passes through.
    if ((res.status !== 403 && res.status !== 429) ||
        !ct.startsWith("text/html")) return null;
    if ((res.headers.get("cf-mitigated") || "").trim().toLowerCase() !== "challenge")
      return null;
    const body = await bpReadBodyUpTo(res, 16384);
    if (body === null) return null;
    if (!body.includes("/cdn-cgi/challenge-platform/")) return null;
    return bpDeniedPage(tu, res.status,
      host + " refused this proxied request",
      "Through BunProxy, " + host + " returned a <strong>" +
      "Cloudflare browser check</strong> (" + res.status +
      ") that cannot complete through a proxy.");
  }
  if (host === "opendev.org") {
    // Anubis egress deny: 200 HTML, exactly one error-code sentence
    // (en/ja), Oh noes! title, never the PoW challenge page.
    if (res.status !== 200 || !ct.startsWith("text/html")) return null;
    const body = await bpReadBodyUpTo(res, 16384);
    if (body === null) return null;
    if (!body.includes("Oh noes!") || !body.includes("Anubis")) return null;
    if (body.includes("Making sure you")) return null;
    const codes = [...body.matchAll(/(?:Access Denied: error code|アクセス拒否[:：] ?エラーコード) ([0-9a-f]{16})\./g)];
    if (codes.length !== 1) return null;
    return bpDeniedPage(tu, 200, "opendev.org refused this proxied request",
      "Through BunProxy, opendev.org returned an <strong>Anubis access-denied page</strong> (error code " +
      codes[0][1] + ").");
  }
  return null;
}
function bpB64UrlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function bpB64UrlDecode(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - b64.length % 4) % 4));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}
function bpOriginHash(origin) {
  return bpPathHash(origin) + bpPathHash(origin + "#bp_c");
}
function bpCookiePathHash(path) {
  return bpPathHash(path) + bpPathHash(path + "#bp_c_path");
}
// RFC 6265 default-path of a request URL pathname.
function bpDefaultCookiePath(pathname) {
  if (!pathname || pathname[0] !== "/") return "/";
  const last = pathname.lastIndexOf("/");
  return last <= 0 ? "/" : pathname.slice(0, last);
}
// Redirect hops need no special casing here (q-bunproxy-promo-0082
// discrimination): upstream fetch is redirect:"manual" and the
// Location is proxified, so the browser follows each hop as a new
// request whose targetUrl IS that hop's URL -- the default-path
// base is per-hop already. Asset-walk/embed retries likewise pass
// their candidate URL as targetUrl to transform.
function bpBridgeSetCookies(rawCookies, targetUrl) {
  const out = [];
  let tu;
  try { tu = new URL(targetUrl); } catch { return out; }
  const prefix = "bp_c_" + bpOriginHash(tu.origin) + "_";
  for (const raw of rawCookies || []) {
    const semi = raw.indexOf(";");
    const pair = (semi >= 0 ? raw.slice(0, semi) : raw).trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (!name) continue;
    const attrs = semi >= 0 ? raw.slice(semi + 1) : "";
    const encoded = encodeURIComponent(value);
    // Duplicate Path attributes: last wins, as in the browser model.
    const pms = [...attrs.matchAll(/(?:^|;)\s*path\s*=\s*([^;]*)/gi)];
    let cpath = pms.length ? pms[pms.length - 1][1].trim().replace(/^"(.*)"$/, "$1") : "";
    if (!cpath.startsWith("/")) cpath = bpDefaultCookiePath(tu.pathname);
    const suffix = cpath === "/" ? "" : "~" + bpCookiePathHash(cpath);
    if (encoded.length + prefix.length + bpB64UrlEncode(name).length + suffix.length > 3800) continue;
    const ss = attrs.match(/(?:^|;)\s*samesite\s*=\s*(lax|strict|none)/i);
    let cookie = prefix + bpB64UrlEncode(name) + suffix + "=" + encoded +
      "; Path=/; SameSite=" + (ss ? ss[1][0].toUpperCase() + ss[1].slice(1).toLowerCase() : "Lax") + "; Secure";
    const maxAge = attrs.match(/(?:^|;)\s*max-age\s*=\s*(-?\d+)/i);
    const expires = attrs.match(/(?:^|;)\s*expires\s*=\s*([^;]+)/i);
    if (maxAge) cookie += "; Max-Age=" + Math.min(Number(maxAge[1]), 34560000);
    else if (expires && !Number.isNaN(Date.parse(expires[1]))) cookie += "; Expires=" + expires[1].trim();
    if (/(?:^|;)\s*httponly(?:\s*;|\s*$)/i.test(attrs)) cookie += "; HttpOnly";
    out.push(cookie);
  }
  return out;
}
// Upstream Cookie header from real proxy-origin cookies: bridge
// cookies for the target origin (decoded to original names) plus
// non-internal cookies page JS set via document.cookie (legacy
// passthrough). Internal bp_* cookies never go upstream.
function bpRealCookiePairs(cookieHeader, targetUrl) {
  const bridge = new Map(), plain = new Map();
  let prefix = null, pathname = "/";
  try {
    const tu = new URL(targetUrl);
    prefix = "bp_c_" + bpOriginHash(tu.origin) + "_";
    pathname = tu.pathname || "/";
  } catch {}
  // Every cookie Path that RFC 6265 path-matches this request:
  // prefixes of pathname ending at a segment boundary or with "/",
  // plus pathname itself. Map hash -> path length for the
  // longest-match-wins rule. Root (legacy name) is length 1.
  const matchLen = new Map();
  for (let i = 1; i <= pathname.length; i++) {
    if (i === pathname.length || pathname[i] === "/") {
      const cand = pathname.slice(0, i);
      if (cand !== "/") matchLen.set(bpCookiePathHash(cand), cand.length);
      if (i < pathname.length) {
        const candSlash = pathname.slice(0, i + 1);
        if (candSlash !== "/") matchLen.set(bpCookiePathHash(candSlash), candSlash.length);
      }
    }
  }
  const best = new Map(); // original name -> {len, value}
  for (const part of (cookieHeader || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (prefix && name.startsWith(prefix)) {
      let rest = name.slice(prefix.length), len = 1;
      const sm = rest.match(/~([0-9a-f]{16})$/);
      if (sm) {
        if (!matchLen.has(sm[1])) continue; // path does not match
        len = matchLen.get(sm[1]);
        rest = rest.slice(0, -17);
      }
      try {
        const orig = bpB64UrlDecode(rest);
        const prev = best.get(orig);
        if (!prev || len > prev.len) best.set(orig, { len, value: decodeURIComponent(value) });
      } catch {}
    } else if (!/^(bp_page|bp_base|bp_root|bp_b_[0-9a-f]{8}|bp_p_[0-9a-f]{8}|bp_c_[0-9a-f]{8}([0-9a-f]{8})?_.*)$/.test(name)) {
      if (!plain.has(name)) plain.set(name, value);
    }
  }
  for (const [n, e] of best) bridge.set(n, e.value);
  return { bridge, plain };
}
// Adoption gate for asset-recovery candidates (q-bunproxy-promo-0068).
// The old gate (status !== 404 && non-HTML, type check for css only)
// adopted S3-style 403 application/xml error bodies and og catch-all
// 200 image/png responses for .js requests, which cut the candidate
// walk short before the correct dir (q-0066 rank10 boundary measured
// unreachable). Adopt only a plain 200 (204 empty / 206 partial would
// also cut the walk short), and require the Content-Type family
// to match the requested extension. js/css are strict (a dir serving
// them as octet-stream/text-plain simply does not win the walk and
// the original 404 stands); binary families keep octet-stream, which
// CDNs commonly use for wasm/fonts/glb.
function bpRetryTypeOk(ext, status, ctRaw) {
  if (status !== 200) return false;
  const ct = (ctRaw || "").toLowerCase().split(";")[0].trim();
  if (ct === "text/html" || ct === "application/xhtml+xml") return false;
  switch (ext) {
    case "js":
    case "mjs":
      // text/plain passes typeOk only so the strong body sniff in
      // bpRetryBodyOk can judge it (q-bunproxy-promo-0070 census:
      // raw-host class -- raw.githubusercontent.com, codeberg/gitea
      // raw -- serves real JS as text/plain; every real CDN measured
      // serves a script CT, and no octet-stream JS was observed in
      // 53 URLs, so octet-stream stays rejected: it is the generic
      // unknown-type bucket where catch-alls hide arbitrary files).
      return /(?:java|ecma)script$/.test(ct) || ct === "text/plain";
    case "css":
      // text/plain passes typeOk only so the strong body sniff in
      // bpRetryBodyOk can judge it (q-bunproxy-promo-0072 census:
      // raw-host class serves real CSS as text/plain --
      // raw.githubusercontent.com bootstrap/normalize/font-awesome,
      // codeberg raw index.css -- while every real CDN measured
      // serves text/css and no octet-stream CSS was observed, so
      // octet-stream stays rejected, same as js in q-0070).
      return ct === "text/css" || ct === "text/plain";
    case "json":
    case "map":
      return ct === "application/json" || ct.endsWith("+json") || ct === "text/plain";
    case "wasm":
      return ct === "application/wasm" || ct === "application/octet-stream";
    case "webp":
    case "png":
    case "jpg":
    case "jpeg":
    case "gif":
    case "svg":
    case "avif":
    case "ico":
      return ct.startsWith("image/");
    case "woff":
    case "woff2":
    case "ttf":
    case "otf":
      return ct.startsWith("font/") || ct.startsWith("application/font") ||
        ct === "application/octet-stream" || ct === "application/x-font-ttf";
    case "mp4":
    case "webm":
      return ct.startsWith("video/") || ct === "application/octet-stream";
    case "mp3":
    case "wav":
      return ct.startsWith("audio/") || ct === "application/octet-stream";
    case "glb":
    case "gltf":
      return ct.startsWith("model/") || ct === "application/octet-stream" ||
        ct === "application/json";
    // Text family (q-bunproxy-promo-0075): bp_base README.md/LICENSE.txt
    // 404d because the retry入口 regex had no text exts at all. CT is
    // enumerated per ext (text/* wholesale would admit text/css/js
    // catch-alls; text/html already rejected above). Raw hosts serve
    // these as text/plain (gitea/gitlab/bitbucket/ghraw measured);
    // octet-stream only where the body sniff has structure to check
    // (xml/csv/tsv/srt/vtt), never for md/txt/yaml/toml whose body is
    // "just text" and cannot gate a binary catch-all.
    case "md":
    case "markdown":
      return ct === "text/plain" || ct === "text/markdown" || ct === "text/x-markdown";
    case "txt":
      return ct === "text/plain";
    case "csv":
      return ct === "text/csv" || ct === "application/csv" || ct === "text/plain" ||
        ct === "application/octet-stream";
    case "tsv":
      return ct === "text/tab-separated-values" || ct === "text/plain" ||
        ct === "application/octet-stream";
    case "yaml":
    case "yml":
      return ct === "application/yaml" || ct === "text/yaml" ||
        ct === "application/x-yaml" || ct === "text/x-yaml" || ct === "text/plain";
    case "toml":
      return ct === "application/toml" || ct === "text/toml" ||
        ct === "application/x-toml" || ct === "text/plain";
    case "xml":
      return ct === "text/xml" || ct === "application/xml" ||
        (ct.endsWith("+xml") && ct !== "image/svg+xml") || ct === "text/plain" ||
        ct === "application/octet-stream";
    case "srt":
      return ct === "text/plain" || ct === "application/x-subrip" ||
        ct === "application/octet-stream";
    case "vtt":
      return ct === "text/vtt" || ct === "text/plain" ||
        ct === "application/octet-stream";
    default:
      return ct !== "";
  }
}
// Body sniff for adoption candidates (q-bunproxy-promo-0069). Census of
// 16 real candidate dirs x 11 exts with nonexistent hashed names: the
// only 200 catch-all was nodejs.org og (image/png for every ext), which
// typeOk alone adopts for image exts incl. svg; no 0-byte 200, no
// octet-stream error body, no same-ext js/css catch-all observed.
// Sniff is therefore narrow: reject empty bodies, HTML/XML error heads
// on text exts, JSON error objects, and binary exts whose magic bytes
// belong to no member of their family (raster/font/container families
// accept each other's magic -- CDNs negotiate formats). A same-family
// placeholder (og PNG for a .png request) is indistinguishable by head
// bytes and remains adopted; that cost is a wrong image, not a broken
// script. Reads at most 2048 bytes off a clone (q-0072: CSS license
// comments and selector lists overflow 512); the original stream
// stays untouched for transform.
// Strong JS head check for the text/plain exception (q-0070). The
// whitelist is deliberately narrow and case-sensitive: a false reject
// only returns to the pre-exception strict behaviour, while a false
// accept would resurrect the catch-all mis-adoption q-0068 removed.
// Comments/directives must be followed by real code within the head
// (a lone /* placeholder */ or "use strict"; stub is rejected), and
// return/yield/throw starts are excluded (invalid at top level, and
// they are the shape of JS-flavoured error snippets).
function bpJsHeadOk(text) {
  let t = text.replace(/^\uFEFF/, "").replace(/^\s+/, "");
  for (;;) {
    const m = t.match(/^\/\*[\s\S]*?\*\//) || t.match(/^\/\/[^\n]*\n/) ||
      t.match(/^(['"])use [a-z ]+\1;?/) || t.match(/^;/);
    if (!m) break;
    t = t.slice(m[0].length).replace(/^\s+/, "");
  }
  if (!t) return false;
  return /^#!/.test(t) ||
    /^(?:import|export|function|var|let|const|class|async|await|new|typeof|void|delete)(?![\w$])/.test(t) ||
    /^[(!~+-]\s*(?:function|async|\(|\{|self\.|window\.|globalThis\.)/.test(t) ||
    /^(?:self|window|globalThis|this)\./.test(t) ||
    /^(?:Object\.defineProperty|System\.register|define\s*\()/.test(t) ||
    /^[A-Za-z_$][\w$]*(?:\.[\w$]+)*\s*=[^=]/.test(t);
}
// Strong CSS head check for the text/plain exception (q-0072).
// Prelude grammar + a declaration inside the first block are both
// required (pi critique): plain-text error sentences, JSON, JS
// bodies and markdown fail the prelude (unknown bare type tokens,
// "=" outside attribute brackets, "(" not after a pseudo, ";" in
// the prelude, JS keyword starts), and empty-block stubs
// (body{}) fail the declaration check. A false reject only returns
// to the pre-exception strict behaviour. Residual: a catch-all
// serving a real CSS rule (body{margin:0}) is indistinguishable.
const BP_CSS_ELEMENTS = new Set(("html head body title base link meta style script div span p a img picture source ul ol li dl dt dd table thead tbody tfoot tr td th caption colgroup col form input button select option optgroup textarea label fieldset legend datalist output h1 h2 h3 h4 h5 h6 header footer main nav section article aside figure figcaption address hgroup search video audio canvas svg path circle rect line polyline polygon g defs use symbol strong em small code pre blockquote q cite abbr time data mark ruby rt rp b i u s sub sup details summary dialog menu iframe embed object dfn kbd samp var wbr area map track").split(" "));
function bpCssDeclOk(rest) {
  const w = rest.slice(0, 1024);
  return /(?:^\s*|[;{]\s*)(--[\w-]+|[*_]?-?[a-zA-Z_][\w-]*)\s*:\s*[^;{}\s]/.test(w) ||
    /(?:--[\w-]+|[*_]?-?[a-zA-Z_][\w-]*)\s*:\s*\S[^;{}]*$/.test(w);
}
function bpCssHeadOk(text) {
  let t = text.replace(/^\uFEFF/, "").replace(/\/\*[\s\S]*?\*\//g, " ");
  const unclosed = t.indexOf("/*");
  if (unclosed >= 0) t = t.slice(0, unclosed);
  t = t.replace(/^\s+/, "");
  for (;;) {
    const m = t.match(/^@charset\s+(?:"[^"\r\n]+"|'[^'\r\n]+')\s*;/i) ||
      t.match(/^@namespace\s+[^;{]+;/i) ||
      t.match(/^@layer\s+[\w\-,\s]+;/i);
    if (!m) break;
    t = t.slice(m[0].length).replace(/^\s+/, "");
  }
  if (!t) return false;
  if (/^@import(?![\w-])/i.test(t)) {
    return /^@import\s+(?:url\(\s*(?:"[^"\s]+"|'[^'\s]+'|[^)\s]+)\s*\)|"[^"\s]+"|'[^'\s]+')\s*(?:[^{;]*);/i.test(t);
  }
  if (t[0] === "@") {
    if (!/^@(?:-(?:webkit|moz|o|ms)-)?(?:media|supports|font-face|keyframes|page|layer|container|property|scope|starting-style|font-feature-values|counter-style|document|color-profile|position-try|viewport|font-palette-values)(?![\w-])/i.test(t)) return false;
    const i = t.indexOf("{");
    if (i < 0 || i > 1536 || t.slice(0, i).includes(";")) return false;
    return bpCssDeclOk(t.slice(i + 1));
  }
  if (!/^[.#:*\[&a-zA-Z_|]/.test(t)) return false;
  if (/^(?:function|const|let|var|return|export|class|if|for|while|switch|try|throw|new|typeof|await|async|import)(?![\w-])/.test(t)) return false;
  const i = t.indexOf("{");
  if (i <= 0 || i > 1536) return false;
  const p = t.slice(0, i).replace(/"[^"\r\n]*"|'[^'\r\n]*'/g, "x");
  if (!/^[A-Za-z0-9\s\-_.,#:\[\]()>+~|=&*^$\\]+$/.test(p)) return false;
  if ((p.match(/\[/g) || []).length !== (p.match(/\]/g) || []).length) return false;
  if ((p.match(/\(/g) || []).length !== (p.match(/\)/g) || []).length) return false;
  if (/[>+~,]\s*$/.test(p) || /^\s*[>+~,)]/.test(p)) return false;
  if (/[.#](?![-_a-zA-Z0-9\\])/.test(p)) return false;
  if (p.replace(/\[[^\]]*\]/g, "").includes("=")) return false;
  if (p.replace(/::?[a-zA-Z-][\w-]*\(/g, "").includes("(")) return false;
  if (p.replace(/::?[a-zA-Z-][\w-]*(?:\([^)]*\))?/g, "").includes(":")) return false;
  const bare = p.replace(/\[[^\]]*\]/g, " ")
    .replace(/::?[a-zA-Z-][\w-]*(?:\([^)]*\))?/g, " ")
    .replace(/[.#][-\w\\]+/g, " ");
  for (const tok of bare.split(/[\s>+~,]+/)) {
    if (!tok || tok === "*" || tok === "&") continue;
    for (const part of tok.split("|")) {
      if (!part || part === "*") continue;
      const name = part.toLowerCase();
      if (BP_CSS_ELEMENTS.has(name) || /^[a-z][a-z0-9]*-[a-z0-9-]+$/.test(name) ||
          part.includes("\\") || tok.includes("|")) continue;
      return false;
    }
  }
  return bpCssDeclOk(t.slice(i + 1));
}
async function bpRetryBodyOk(ext, res, method, ctRaw) {
  const ct = (ctRaw || "").toLowerCase().split(";")[0].trim();
  const plainJs = (ext === "js" || ext === "mjs") && ct === "text/plain";
  const plainCss = ext === "css" && ct === "text/plain";
  // HEAD carries no body to sniff, so the text/plain exception cannot
  // apply; script-CT candidates keep the existing length check.
  if (method === "HEAD") return !plainJs && !plainCss && res.headers.get("Content-Length") !== "0";
  if (!res.body) return false;
  let head;
  try {
    const reader = res.clone().body.getReader();
    const chunks = [];
    let total = 0;
    while (total < 2048) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    try { await reader.cancel(); } catch {}
    head = new Uint8Array(Math.min(total, 2048));
    let off = 0;
    for (const c of chunks) {
      const take = Math.min(c.length, head.length - off);
      head.set(c.subarray(0, take), off);
      off += take;
      if (off >= head.length) break;
    }
  } catch { return false; }
  if (head.length === 0) return false;
  const ascii = (a, b) => String.fromCharCode(...head.subarray(a, b));
  const magic = (...bytes) => bytes.every((b, i) => head[i] === b);
  // First non-whitespace/BOM byte, for text-family checks.
  let i = (head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf) ? 3 : 0;
  while (i < head.length && (head[i] === 0x20 || head[i] === 0x09 || head[i] === 0x0a || head[i] === 0x0d)) i++;
  const first = head[i];
  switch (ext) {
    case "js": case "mjs":
      if (plainJs) return bpJsHeadOk(new TextDecoder().decode(head));
      return first !== 0x3c; // "<": HTML/XML error wearing a script CT
    case "css":
      if (plainCss) return bpCssHeadOk(new TextDecoder().decode(head));
      return first !== 0x3c;
    case "json": case "map": {
      if (!"{[\"0123456789tfn-".includes(String.fromCharCode(first))) return false;
      const text = new TextDecoder().decode(head.subarray(i));
      return !/^\{\s*"errors?"\s*:/.test(text);
    }
    case "svg": {
      if (first !== 0x3c) return false;
      const text = new TextDecoder().decode(head).toLowerCase();
      return text.includes("<svg") || text.includes("<?xml") ||
        text.includes("<!doctype") || text.includes("<!--");
    }
    case "wasm":
      return magic(0x00, 0x61, 0x73, 0x6d);
    case "png": case "jpg": case "jpeg": case "gif": case "webp":
    case "avif": case "ico":
      return magic(0x89, 0x50, 0x4e, 0x47) || magic(0xff, 0xd8) ||
        ascii(0, 4) === "GIF8" || (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") ||
        (ascii(4, 8) === "ftyp" && /^(avif|avis|mif1|mif2|heic|heix)$/.test(ascii(8, 12))) ||
        magic(0x00, 0x00, 0x01, 0x00) || magic(0x00, 0x00, 0x02, 0x00) ||
        ascii(0, 2) === "BM";
    case "woff": case "woff2": case "ttf": case "otf":
      return ["wOFF", "wOF2", "true", "OTTO", "ttcf"].includes(ascii(0, 4)) ||
        magic(0x00, 0x01, 0x00, 0x00);
    case "mp4": case "webm":
      return ascii(4, 8) === "ftyp" || magic(0x1a, 0x45, 0xdf, 0xa3);
    case "mp3": case "wav":
      return ascii(0, 3) === "ID3" || (head[0] === 0xff && (head[1] & 0xe0) === 0xe0) ||
        ascii(0, 4) === "RIFF" || ascii(0, 4) === "OggS" || ascii(0, 4) === "fLaC";
    case "glb":
      return ascii(0, 4) === "glTF";
    case "gltf":
      return ascii(0, 4) === "glTF" || first === 0x7b;
    case "md": case "markdown": case "txt": case "csv": case "tsv":
    case "yaml": case "yml": case "toml": case "xml": case "srt": case "vtt": {
      // Text-family sniff (q-bunproxy-promo-0075, pi critique): a
      // false accept is fail-silent (wrong README shown as correct),
      // a false reject only keeps the original 404, so err strict.
      // UTF-16 BOM text (Windows .txt) cannot be sniffed as utf-8;
      // the CT gate already passed, accept.
      if ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff))
        return true;
      if (head.includes(0)) return false;
      const text = new TextDecoder().decode(head.subarray(i));
      if (!text.trim()) return false;
      const low = text.toLowerCase();
      // HTML document / SPA shell wearing a text CT, JSON error
      // object, and plain-text 404 sentences served with 200.
      if (/^<(?:!doctype\s+html|html|head|body|script|style)(?=[\s>])/.test(low)) return false;
      if (/^\{\s*"(?:errors?|message|detail|status|code)"\s*:/.test(text)) return false;
      if (/^404[:\s]/.test(text) || /^not found\b/i.test(text)) return false;
      if (ext === "xml") {
        if (first !== 0x3c) return false;
        if (low.includes("<html")) return false;
        // Root element must not be an HTML/SVG tag (error shell).
        const root = low.replace(/^<\?xml[\s\S]*?\?>/, "").replace(/^<!--[\s\S]*?-->/, "")
          .replace(/^<!doctype[^>]*>/, "").trimStart();
        return !/^<\/?(?:html|head|body|div|span|script|style|svg|p|a)(?=[\s>/])/.test(root);
      }
      // Tag-like start is an HTML fragment error page, not text.
      // Markdown may open with an HTML comment (badge blocks).
      if (/^<[a-z]/i.test(text)) return false;
      if (/^<!/.test(text) && !(ext === "md" || ext === "markdown") ) return false;
      if (/^<!/.test(text) && !text.startsWith("<!--")) return false;
      if (ext === "srt" || ext === "vtt")
        return text.includes("-->") || /^WEBVTT\b/.test(text);
      if (ext === "csv") return text.split("\n", 5).some((l) => l.includes(","));
      if (ext === "tsv") return text.split("\n", 5).some((l) => l.includes("\t"));
      return true;
    }
    default:
      return first !== 0x3c;
  }
}
// An adopted text/plain JS candidate must be re-typed before
// transform: left as text/plain it would skip rewriteJs entirely and
// module/worker loads (and nosniff classic scripts) would refuse it,
// making the rescue meaningless (q-0070).
// Canary probe for image adoption (q-bunproxy-promo-0071). Wider census
// (78 dirs x 7 exts): the only 200 catch-alls were 11 image-generator /
// placeholder dirs (nodejs og, opengraph.githubassets, robohash,
// gravatar, dicebear, ui-avatars, dummyimage, chart generators) plus one
// SPA-HTML dir the sniff already rejects; no same-ext js/css/json
// type-matching catch-all in 78 dirs, so the probe is image-only and
// script/style rescue keeps its existing gates untouched. A binary
// "canary also passes -> reject" rule was rejected on pi critique:
// mixed dirs (real files + default-image fallback) exist, so rejection
// needs identity or generator context -- canary passes the same gates
// AND (same Content-Length or ETag as the candidate: constant
// placeholder) OR the dir itself is a known generator shape (/og/,
// avatar, robohash, thum.io/mshots screenshot generators, ...:
// name-generated placeholder, which identity cannot catch, e.g.
// nodejs og; thum.io measured q-0073 returning a name-varying GIF
// with no Content-Length/ETag for nonexistent targets). The canary
// carries the candidate's search minus identity/signature keys
// (q-0073 transform-dir census): path-based transformers
// (Cloudinary/imgix/ImageKit/Photon/Gumlet) 404 the canary with or
// without transform params, so legit rescue is untouched, while
// search-side fallback (imgix default=) and search-side transforms
// (?w=) now fire for the canary under the same conditions as the
// candidate, aligning Content-Length for the identity check.
// Identity keys (url= for wsrv/microlink/Next) are stripped so the
// canary does not return the candidate's own image and reject a
// legit identity-in-search rescue. Everything else fails open: canary
// error/timeout/429/403/3xx/type-or-body mismatch adopts the candidate,
// and a differing-body canary in a non-generator dir adopts too
// (mixed-dir residual accepted). At most 2 probes per request, no
// cross-request cache (poisoning surface, pi critique).
const BP_IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "svg"]);
const BP_TEXT_EXTS = new Set(["md", "markdown", "txt", "csv", "tsv", "yaml", "yml", "toml", "xml", "srt", "vtt"]);
function bpGeneratorDir(dir) {
  try {
    const u = new URL(dir);
    return /(?:^|[/._-])(og|opengraph|avatar|avatars|dicebear|robohash|dummyimage|placehold|placeholder|gravatar|ui-avatars|thum|mshots)(?:[/._-]|$)/i
      .test(u.hostname + u.pathname);
  } catch { return false; }
}
const BP_CANARY_STRIP_KEYS = new Set(["url", "src", "target", "u", "uri",
  "image", "img", "domain", "host", "site", "page", "href", "link",
  "source", "input", "file", "path", "ssl", "s", "sig", "signature",
  "token", "expires", "key"]);
async function bpCanaryOk(ext, dir, candRes, reqHeaders, reqUrl, search) {
  if (!BP_IMAGE_EXTS.has(ext) && !BP_TEXT_EXTS.has(ext)) return true;
  let canary;
  let rand = "";
  try {
    rand = [...crypto.getRandomValues(new Uint8Array(8))]
      .map((b) => b.toString(16).padStart(2, "0")).join("");
    const cu = new URL(`./bp-canary-${rand}.${ext}`, dir);
    if (search) {
      for (const [k, v] of new URLSearchParams(search))
        if (!BP_CANARY_STRIP_KEYS.has(k.toLowerCase())) cu.searchParams.append(k, v);
    }
    const canaryUrl = cu.href;
    if (isBlockedTarget(canaryUrl)) return true;
    canary = await fetch(canaryUrl, {
      method: "GET",
      headers: HeaderManager.prepareRequest(reqHeaders, canaryUrl, reqUrl),
      redirect: "manual",
      signal: AbortSignal.timeout(bpGeneratorDir(dir) ? 6000 : 3000)
    });
  } catch { return true; }
  try {
    const ct = (canary.headers.get("Content-Type") || "").toLowerCase();
    // Generator dirs may 403/429 a fresh canary name (uncached
    // generation blocked, thum.io measured q-0073: 403 image/png)
    // while serving a cached candidate; an image-CT block from a
    // known generator shape is still generator evidence.
    if (bpGeneratorDir(dir) && (canary.status === 403 || canary.status === 429) &&
        ct.startsWith("image/")) return false;
    if (!bpRetryTypeOk(ext, canary.status, ct)) return true;
    if (!await bpRetryBodyOk(ext, canary, "GET", ct)) return true;
    if (BP_TEXT_EXTS.has(ext)) {
      // Text catch-alls are fixed-sentence ("OK") or name-echo
      // generators (q-bunproxy-promo-0075 pi critique): reject when
      // the canary body head matches the candidate's, or echoes the
      // canary token. CL/ETag identity alone misses dirs that vary
      // validators; body-head compare is the stronger signal here.
      const headText = async (r) => {
        try {
          const reader = r.clone().body.getReader();
          const chunks = []; let total = 0;
          while (total < 2048) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value); total += value.length;
          }
          try { await reader.cancel(); } catch {}
          const buf = new Uint8Array(Math.min(total, 2048));
          let off = 0;
          for (const c of chunks) {
            const take = Math.min(c.length, buf.length - off);
            buf.set(c.subarray(0, take), off); off += take;
            if (off >= buf.length) break;
          }
          return new TextDecoder().decode(buf).trim();
        } catch { return null; }
      };
      const [candHead, canaryHead] = [await headText(candRes), await headText(canary)];
      if (canaryHead && canaryHead.includes(rand)) return false;
      const cl2 = candRes.headers.get("Content-Length");
      const ccl2 = canary.headers.get("Content-Length");
      if (candHead && canaryHead && candHead === canaryHead &&
          (!cl2 || !ccl2 || cl2 === ccl2)) return false;
      return true;
    }
    const cl = candRes.headers.get("Content-Length");
    const ccl = canary.headers.get("Content-Length");
    const et = candRes.headers.get("ETag");
    const cet = canary.headers.get("ETag");
    const identical = (cl && ccl && cl === ccl && cl !== "0") || (et && cet && et === cet);
    return !(identical || bpGeneratorDir(dir));
  } catch { return true; }
  finally { try { if (canary.body) await canary.body.cancel(); } catch {} }
}
function bpAdoptRes(ext, res, ctRaw) {
  const ct = (ctRaw || "").toLowerCase().split(";")[0].trim();
  if (ct !== "text/plain" || (ext !== "js" && ext !== "mjs" && ext !== "css")) return res;
  const headers = new Headers(res.headers);
  // css likewise (q-0072): left as text/plain it would skip rewriteCss
  // and nosniff stylesheet loads would refuse it. Census raw-host CSS
  // is utf-8 throughout, matching the js precedent.
  headers.set("Content-Type", ext === "css" ? "text/css; charset=utf-8" : "text/javascript; charset=utf-8");
  return new Response(res.body, { status: res.status, headers });
}
var UrlManager = class {
  static {
    __name(this, "UrlManager");
  }
  /**
   * Resolves the target URL from the request context.
   * Strategies: 1. Primary Param -> 2. Legacy Param -> 3. Path Suffix -> 4. MediaWiki Fix -> 5. Referer Recovery
   */
  static resolveTarget(reqUrl, request) {
    let target = reqUrl.searchParams.get(CONFIG.PARAM_TARGET) || reqUrl.searchParams.get(CONFIG.PARAM_FALLBACK);
    if (reqUrl.pathname.startsWith(CONFIG.PATH_PROXY + "/") && /\/_\/(js|ss)\//.test(reqUrl.pathname)) {
      // Path-preserving Closure URL: the pathname IS the upstream path.
      // The loader re-emits the base URL query, so __proxy_target__ here
      // points at the base bundle, not this module; pathname wins.
      let origin = "https://www.youtube.com";
      try {
        if (target) origin = new URL(target).origin;
        else {
          const ref = new URL(request.headers.get("Referer") || "");
          const refTarget = ref.searchParams.get(CONFIG.PARAM_TARGET) || ref.searchParams.get(CONFIG.PARAM_FALLBACK);
          if (refTarget) origin = new URL(refTarget).origin;
        }
      } catch {
      }
      const params = new URLSearchParams(reqUrl.search);
      params.delete(CONFIG.PARAM_TARGET);
      params.delete(CONFIG.PARAM_FALLBACK);
      params.delete(CONFIG.PARAM_BPV);
      const qs = params.toString();
      return origin + reqUrl.pathname.slice(CONFIG.PATH_PROXY.length) + (qs ? "?" + qs : "");
    }
    if (!target && reqUrl.pathname.startsWith(CONFIG.PATH_PROXY + "/") && /\/_\/(js|ss)\//.test(reqUrl.pathname)) {
      // Google Closure loader module URLs constructed client-side from the
      // path-preserving base (see wrap): /proxy/s/_/.../_/js/k=... with no
      // target param. Origin comes from the referer's embedded target.
      let origin = "https://www.youtube.com";
      try {
        const ref = new URL(request.headers.get("Referer") || "");
        const refTarget = ref.searchParams.get(CONFIG.PARAM_TARGET) || ref.searchParams.get(CONFIG.PARAM_FALLBACK);
        if (refTarget) origin = new URL(refTarget).origin;
      } catch {
      }
      return origin + reqUrl.pathname.slice(CONFIG.PATH_PROXY.length) + reqUrl.search;
    }
    if (!target && reqUrl.pathname.startsWith(CONFIG.PATH_PROXY + "/")) {
      const potentialEncoded = reqUrl.pathname.slice(CONFIG.PATH_PROXY.length + 1);
      if (potentialEncoded) {
        target = this.decodeSafe(potentialEncoded);
      }
    }
    if (!target && reqUrl.pathname !== "/" && reqUrl.pathname !== CONFIG.PATH_SCRIPT && reqUrl.pathname !== "/favicon.ico") {
      // Virtual-path reload recovery (q-bunproxy-promo-0053): the
      // client guard replaceStates /proxy?__proxy_target__=<upstream>
      // to the upstream pathname, so reload / SPA-route reload arrives
      // here as a bare upstream path. The bp_page cookie (set on every
      // HTML response) names the last page's origin; a navigation
      // request for any path is that site's route, and an exact
      // pathname match is accepted even without Sec-Fetch headers.
      // Non-navigation asset requests keep the Referer/bp_base
      // recovery below, so chunk resolution cannot be hijacked by a
      // stale bp_page from another tab.
      // Challenge-path origin (q-bunproxy-promo-0078): Anubis
      // pass-challenge etc. escape /proxy form as bare
      // /.within.website/... navigations. The bp_p_<pathname hash>
      // cookie is Path-scoped and first-forge-wins, so a second
      // forge's pass-challenge was misdelivered to the first forge's
      // Anubis instance (q-0076: error pages all named framagit).
      // For challenge paths the Referer's embedded target origin
      // wins and bp_p is never consulted; bp_page (updated by the
      // challenge page itself) is the fallback below.
      if (bpIsChallengePath(reqUrl.pathname)) {
        try {
          const ref = new URL(request.headers.get("Referer") || "");
          const refTarget = ref.searchParams.get(CONFIG.PARAM_TARGET) || ref.searchParams.get(CONFIG.PARAM_FALLBACK);
          if (refTarget) return new URL(refTarget).origin + reqUrl.pathname + reqUrl.search;
        } catch {}
      }
      try {
        const isNavReq = request.headers.get("Sec-Fetch-Dest") === "document" ||
          request.headers.get("Sec-Fetch-Mode") === "navigate";
        if (isNavReq && !bpIsChallengePath(reqUrl.pathname)) {
          const cookieHeader = request.headers.get("Cookie") || "";
          const pathCookie = "bp_p_" + bpPathHash(reqUrl.pathname) + "=";
          const at = cookieHeader.indexOf(pathCookie);
          if (at >= 0 && (at === 0 || cookieHeader[at - 1] === " " || cookieHeader[at - 1] === ";")) {
            const origin = decodeURIComponent(cookieHeader.slice(at + pathCookie.length).split(";")[0]);
            return new URL(origin).origin + reqUrl.pathname + reqUrl.search;
          }
        }
      } catch {
      }
      try {
        const pm = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_page=([^;]+)/);
        if (pm) {
          const bpPage = new URL(decodeURIComponent(pm[1]));
          const isNav = request.headers.get("Sec-Fetch-Dest") === "document" ||
            request.headers.get("Sec-Fetch-Mode") === "navigate";
          if (isNav || reqUrl.pathname === bpPage.pathname)
            return bpPage.origin + reqUrl.pathname + reqUrl.search;
        }
      } catch {
      }
      // Delayed-chunk recovery: a module served from /proxy?__proxy_target__=
      // has import.meta.url on the proxy origin, so relative chunk imports
      // resolve to the proxy root (/<chunk>.js -> 400; GitHub wp-runtime /
      // app-runtime chunks, measured 2026-12-10 q-bunproxy-promo-0032).
      // The Referer of such a request is the importing module's proxy URL,
      // whose embedded target gives the real base to resolve against.
      try {
        const ref = new URL(request.headers.get("Referer") || "");
        const refTarget = ref.searchParams.get(CONFIG.PARAM_TARGET) || ref.searchParams.get(CONFIG.PARAM_FALLBACK);
        // Resolve inside the referer target's directory, not its root:
        // the chunk sits next to the importing module (/assets/<chunk>),
        // while the browser dropped that directory resolving against
        // import.meta.url's /proxy path.
        if (refTarget) {
          // Path already carrying the module directory (/c/codec.wasm
          // fetched from a blob worker, Squoosh q-0037) must not be
          // re-rooted under that directory again (/c/c/... 404 HTML
          // fed to WebAssembly.instantiate).
          const refDir = new URL(".", refTarget).pathname;
          if (refDir !== "/" && reqUrl.pathname.startsWith(refDir))
            return new URL(reqUrl.pathname + reqUrl.search, refTarget).href;
          return new URL("." + reqUrl.pathname + reqUrl.search, refTarget).href;
        }
      } catch {
      }
      // No usable Referer (no-referrer modules/workers): fall back to the
      // asset-base cookie set when JS/CSS was served (see transform).
      // Only reached for paths that would otherwise 400. The per-origin
      // bp_b cookie keyed by the last page's origin wins over the shared
      // bp_base when present (q-bunproxy-promo-0058).
      let m = null;
      try {
        const pm2 = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_page=([^;]+)/);
        if (pm2) {
          const pageOrigin = new URL(decodeURIComponent(pm2[1])).origin;
          m = (request.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)bp_b_" + bpPathHash(pageOrigin) + "=([^;]+)"));
        }
      } catch {
      }
      if (!m) m = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_base=([^;]+)/);
      if (m) {
        try {
          const bpBase = bpDirFromBValue(m[1]);
          const bpDir = new URL(bpBase).pathname;
          if (bpDir !== "/" && reqUrl.pathname.startsWith(bpDir))
            return new URL(reqUrl.pathname + reqUrl.search, bpBase).href;
          return new URL("." + reqUrl.pathname + reqUrl.search, bpBase).href;
        } catch {
        }
      }
    }
    if (target) {
      try {
        // NOTE: 以前ここにあった load.php の正規表現
        // (origin と load.php の間のパスを削るもの) は削除した。
        // MediaWiki の load.php は標準でサブディレクトリ配下
        // (Wikipedia は /w/load.php) にあり、この正規表現は
        // /w/load.php を /load.php へ潰して上流 404 を招いていた。
        // ルート直下の設置では no-op だったため削除しても既存動作は壊れない。
        new URL(target);
        return target;
      } catch {
        return this.recoverFromReferer(request.headers.get("Referer"), reqUrl.href, target);
      }
    }
    return null;
  }
  /**
   * Attempts to reconstruct the target URL using the Referer header + current query params.
   * Useful when sites (like Bing) submit forms with relative parameters that collide/override our params.
   */
  static recoverFromReferer(referer, currentFullUrl, invalidTargetFragment) {
    if (!referer) return null;
    try {
      const refUrl = new URL(referer);
      if (refUrl.pathname.includes(CONFIG.PATH_PROXY)) {
        const baseTarget = refUrl.searchParams.get(CONFIG.PARAM_TARGET) || refUrl.searchParams.get(CONFIG.PARAM_FALLBACK);
        if (baseTarget) {
          return this.mergeQueryParams(baseTarget, currentFullUrl, invalidTargetFragment);
        }
      }
    } catch (e) {
    }
    return null;
  }
  static mergeQueryParams(baseUrl, overrideUrl, excludeVal) {
    try {
      const base = new URL(baseUrl);
      const override = new URL(overrideUrl);
      override.searchParams.forEach((val, key) => {
        if (key !== CONFIG.PARAM_TARGET && key !== CONFIG.PARAM_FALLBACK && key !== CONFIG.PARAM_BPV && val !== excludeVal) {
          base.searchParams.set(key, val);
        }
      });
      return base.href;
    } catch {
      return baseUrl;
    }
  }
  /** Encodes a target URL for use in the proxy. */
  static wrap(targetUrl) {
    // Google Closure loader (YouTube ytembeds base-js/base-css) validates
    // its own script URL: path must contain /_/js/ or /_/ss/ plus /k=,
    // and it parses k=/am=/rs= segments out of the path to build module
    // URLs. The plain /proxy?__proxy_target__= form fails that check
    // (Error: la -> writeEmbed undefined -> black embed). Preserve the
    // original path after /proxy for those URLs; routing still keys off
    // the __proxy_target__ param.
    try {
      const u = new URL(targetUrl);
      // Rewrite-version stamp (q-bunproxy-promo-0047): a rewritten
      // JS/CSS body is a function of (upstream body, rewrite logic).
      // Upstream immutable pins the first; bpv pins the second, so the
      // URL itself changes whenever the rewrite logic does and a
      // cached copy can never be a stale rewrite. Only JS/CSS (the
      // classes we rewrite); extensionless JS/CSS (load.php etc.)
      // gets no stamp and falls to no-cache on the response side.
      const bpv = (/\.(js|mjs|css)$/i.test(u.pathname) || /\/_\/(js|ss)\//.test(u.pathname))
        ? `&${CONFIG.PARAM_BPV}=${rewriteVersion()}` : "";
      if (/\/_\/(js|ss)\//.test(u.pathname)) {
        return `${CONFIG.PATH_PROXY}${u.pathname}?${CONFIG.PARAM_TARGET}=${encodeURIComponent(targetUrl)}${bpv}`;
      }
      return `${CONFIG.PATH_PROXY}?${CONFIG.PARAM_TARGET}=${encodeURIComponent(targetUrl)}${bpv}`;
    } catch {
    }
    return `${CONFIG.PATH_PROXY}?${CONFIG.PARAM_TARGET}=${encodeURIComponent(targetUrl)}`;
  }
  /** Rewrites a resource URL (CSS/JS import) to be proxied. */
  static proxify(resource, baseUrl) {
    if (!resource) return "";
    resource = String(resource).trim()
      .replace(/^(&quot;|&#0*34;|&#x0*22;|["'])+/i, "")
      .replace(/(&quot;|&#0*34;|&#x0*22;|["'])+$/i, "");
    if (/^(#|javascript:|data:|blob:|about:|mailto:|tel:)/i.test(resource)) return resource;
    try {
      if (resource.startsWith("http")) return this.wrap(resource);
      return this.wrap(new URL(resource, baseUrl).href);
    } catch (e) {
      return resource;
    }
  }
  static decodeSafe(str) {
    try {
      return decodeURIComponent(str);
    } catch {
      return str;
    }
  }
};
var HeaderManager = class {
  static {
    __name(this, "HeaderManager");
  }
  static prepareRequest(headers, targetUrl, requestUrl) {
    const cleaned = new Headers(headers);
    CONFIG.BLOCKED_REQ_HEADERS.forEach((h) => cleaned.delete(h));
    // Transformed bodies (HTML/JS/CSS/manifest) must never be revalidated
    // against the UPSTREAM validator: the browser cached our rewritten
    // body under the upstream ETag, so an upstream 304 revived the stale
    // rewrite wholesale, including an old s_override ?v= reference
    // (v36/v39 mixed delivery measured q-bunproxy-promo-0037; squoosh
    // no-cache+stable ETag reproduced the 304 passthrough 2026-12-11
    // q-bunproxy-promo-0040). Drop conditional headers for classes we
    // transform; untransformed passthrough (images/fonts/wasm) keeps
    // them, where the upstream validator is correct.
    try {
      const tp = new URL(targetUrl).pathname;
      const accept = (cleaned.get("Accept") || "").toLowerCase();
      const transformable = /\.(html?|js|mjs|css|webmanifest)$/i.test(tp) ||
        /\/manifest\.json$/i.test(tp) ||
        accept.includes("text/html") || accept.includes("text/css") ||
        accept.includes("javascript");
      if (transformable) {
        for (const h of ["if-none-match", "if-modified-since", "if-range", "range"]) cleaned.delete(h);
      }
    } catch {}
    const proxyCookies = cleaned.get(CONFIG.HEADER_REQ_COOKIE);
    cleaned.delete(CONFIG.HEADER_REQ_COOKIE);
    // Cookie merge (q-bunproxy-promo-0078): jar cookies
    // (X-Proxy-Cookie) + real proxy-origin cookies decoded by
    // bpRealCookiePairs (bridge for this origin wins on clash;
    // document.cookie passthrough fills gaps). Internal bp_*
    // cookies are stripped -- they used to leak upstream raw.
    {
      const merged = new Map();
      for (const part of (proxyCookies || "").split(";")) {
        const eq = part.indexOf("=");
        if (eq <= 0) continue;
        merged.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
      }
      const real = bpRealCookiePairs(cleaned.get("Cookie") || "", targetUrl);
      for (const [n, v] of real.plain) if (!merged.has(n)) merged.set(n, v);
      for (const [n, v] of real.bridge) merged.set(n, v);
      if (merged.size) cleaned.set("Cookie", [...merged].map(([n, v]) => n + "=" + v).join("; "));
      else cleaned.delete("Cookie");
    }
    const origin = new URL(targetUrl).origin;
    cleaned.set("Origin", origin);
    const referer = cleaned.get("Referer");
    if (referer && referer.includes(CONFIG.PARAM_TARGET)) {
      try {
        const refUrl = new URL(referer);
        const embeddedTarget = refUrl.searchParams.get(CONFIG.PARAM_TARGET) || refUrl.searchParams.get(CONFIG.PARAM_FALLBACK);
        if (embeddedTarget) cleaned.set("Referer", embeddedTarget);
        else cleaned.set("Referer", origin);
      } catch {
        cleaned.set("Referer", origin);
      }
    } else {
      cleaned.set("Referer", origin);
    }
    // YouTube embed identity (q-bunproxy-promo-0025, measured 2026-12-10):
    // since 2025-08 the embedded player requires the embedding site to
    // identify itself via Referer. Claiming to be youtube.com (the generic
    // same-site spoof above) makes previewPlayabilityStatus ERROR 152-4;
    // no Referer gives 153; the proxy's own origin gives OK /
    // playableInEmbed. So for /embed/ targets, and for youtubei calls
    // whose embedded referer target is an /embed/ page, present the
    // proxy origin as the embedder instead.
    const target = new URL(targetUrl);
    if (/(^|\.)youtube(-nocookie)?\.com$/.test(target.hostname) && requestUrl) {
      let fromEmbed = target.pathname.startsWith("/embed/");
      if (!fromEmbed && referer && referer.includes(CONFIG.PARAM_TARGET)) {
        try {
          const embedded = new URL(referer).searchParams.get(CONFIG.PARAM_TARGET) || new URL(referer).searchParams.get(CONFIG.PARAM_FALLBACK);
          if (embedded && new URL(embedded).pathname.startsWith("/embed/")) fromEmbed = true;
        } catch {}
      }
      if (fromEmbed) {
        const proxyOrigin = new URL(requestUrl).origin;
        cleaned.set("Origin", proxyOrigin);
        cleaned.set("Referer", proxyOrigin + "/");
      }
    }
    if (origin.includes("googlevideo.com")) {
      cleaned.set("Origin", "https://www.youtube.com");
      cleaned.set("Referer", "https://www.youtube.com/");
    }
    // YouTube consent hygiene: without CONSENT/SOCS cookies YouTube may
    // serve the consent interstitial instead of the page. NOTE (measured
    // 2026-12-10, q-bunproxy-promo-0018): browser-like headers + these
    // cookies do NOT reduce the google.com/sorry bot-check rate (baseline
    // 2/6 sorry vs enriched 3/6 through the live Worker). Sorry avoidance
    // is handled by retry + embed fallback in the fetch handler, not here.
    if (/(^|\.)youtube(-nocookie)?\.com$/.test(new URL(targetUrl).hostname)) {
      if (!cleaned.get("Accept-Language")) cleaned.set("Accept-Language", "ja,en-US;q=0.9,en;q=0.8");
      const cookie = cleaned.get("Cookie") || "";
      if (!/(^|;\s*)CONSENT=/.test(cookie)) {
        const consent = "CONSENT=YES+cb.20240101-00-p0.en+FX+667; SOCS=CAISNQgDEitib3FfaWRlbnRpdHlmcm9udGVuZHVpc2VydmVyXzIwMjQwMTAxLjA3X3AxGgJlbiACGgYIgJ7prQY";
        cleaned.set("Cookie", cookie ? `${cookie}; ${consent}` : consent);
      }
    }
    return cleaned;
  }
  // cacheClass: "no-store" (HTML/manifest/redirect: per-user cookies are
  // embedded, and a cached rewrite pins an old s_override version),
  // "asset" (rewritten JS/CSS: keep browser caching for hashed immutable
  // assets but never shared/edge caching, which strips the bp_base
  // Set-Cookie on hit, q-0037), or undefined (untransformed passthrough).
  static prepareResponse(headers, status, cacheClass, bpv, targetUrl) {
    const cleaned = new Headers(headers);
    const initCookies = [];
    CONFIG.BLOCKED_RES_HEADERS.forEach((h) => cleaned.delete(h));
    const rawCookies = typeof cleaned.getSetCookie === "function" ? cleaned.getSetCookie() : [];
    if (rawCookies.length === 0) {
      const c = cleaned.get("set-cookie");
      if (c) rawCookies.push(c);
    }
    if (rawCookies.length > 0) {
      cleaned.delete("Set-Cookie");
      initCookies.push(...rawCookies);
      cleaned.set(CONFIG.HEADER_RES_COOKIE, JSON.stringify(rawCookies));
      cleaned.append("Access-Control-Expose-Headers", CONFIG.HEADER_RES_COOKIE);
      // Effective target (q-bunproxy-promo-0082, pi audit): on a
      // server-internal retry (asset walk/embed) the browser URL
      // still names the original target, so the jar's default-path
      // base would diverge from the bridge's candidate-URL base.
      // Name the URL that actually produced these Set-Cookies.
      if (targetUrl) {
        cleaned.set(CONFIG.HEADER_RES_TARGET, targetUrl);
        cleaned.append("Access-Control-Expose-Headers", CONFIG.HEADER_RES_TARGET);
      }
      if (targetUrl) for (const c of bpBridgeSetCookies(rawCookies, targetUrl)) cleaned.append("Set-Cookie", c);
    }
    if (cacheClass) {
      // The rewritten body is not the upstream body; its validators and
      // freshness must not ride along (see prepareRequest note).
      for (const h of ["etag", "last-modified", "age", "expires"]) cleaned.delete(h);
      if (cacheClass === "no-store") {
        cleaned.set("Cache-Control", "no-store");
      } else if (cacheClass === "asset") {
        const upstreamCc = (headers.get("Cache-Control") || "").toLowerCase();
        // Stale-rewrite exclusion (q-bunproxy-promo-0047, superseding
        // the q-0040 1h bound): this zone's edge caches even "private"
        // responses (CF-Cache-Status: HIT measured 2026-12-11), so a
        // long max-age is only safe when the URL itself versions the
        // rewrite. That is exactly bpv === current rewriteVersion()
        // plus upstream immutable (upstream body pinned by its own
        // hashed URL). Everything else -- unversioned, old bpv,
        // non-immutable upstream, or an upstream Set-Cookie riding in
        // X-Proxy-Set-Cookie -- is no-cache, and conditional headers
        // are stripped upstream-side (prepareRequest), so revalidation
        // always returns a fresh 200 rewrite. No stale window remains.
        const versioned = bpv && bpv === rewriteVersion() &&
          upstreamCc.includes("immutable") && rawCookies.length === 0;
        cleaned.set("Cache-Control", versioned
          ? "private, max-age=31536000, immutable"
          : "private, no-cache, must-revalidate");
      }
    } else if (rawCookies.length > 0) {
      // Passthrough body carrying user-specific cookies (moved to
      // X-Proxy-Set-Cookie above) must not enter a shared cache.
      cleaned.set("Cache-Control", "private, no-cache, must-revalidate");
    }
    // Proxied content must never enter a search index under the
    // mirror host (mirror protocol, docs/MIRROR.md).
    cleaned.set("X-Robots-Tag", "noindex, nofollow");
    cleaned.set("Access-Control-Allow-Origin", "*");
    cleaned.set("Access-Control-Allow-Credentials", "true");
    return { headers: cleaned, initCookies };
  }
};

// Worker-realm bootstrap (q-bunproxy-promo-0050): a dedicated/shared
// worker script served through /proxy runs in a realm the page override
// cannot reach, and its response carried no CSP, so absolute
// importScripts/fetch/XHR URLs inside the worker went DIRECT (measured:
// absImport succeeded against jsDelivr, fetch/XHR to example.com were
// attempted, only CORS saved the response). Relative importScripts
// resolved against the /proxy path and only survived via the q-0049
// root-chunk 302. Prepend a guard to every rewritten JS body: it is a
// no-op in documents (typeof document) and in blob/data workers (no
// __proxy_target__ in location; those inherit the page CSP), and in a
// proxied worker it wraps importScripts/fetch/XHR/Worker/EventSource/
// WebSocket/sendBeacon so every URL is resolved against the UPSTREAM
// target (relative and root-absolute alike) and re-proxified with bpv
// stamped on JS/CSS. A proxy-origin path the worker constructed itself
// (Squoosh: new URL("/c/<codec>.wasm", moduleUri)) is read as the
// upstream path it names -- except a single-segment root path, which
// is how a loader resolving against the /proxy module URL loses the
// asset directory (Squoosh AMD: /util-<hash>.js for /c/util-<hash>.js);
// those stay root-relative so the q-0049 redirect recovery re-roots
// them under bp_base and stamps the explicit target. Non-literal
// dynamic import() cannot be
// wrapped; the CSP header rewriteJs adds to JS responses is the
// backstop there (CSP on a page script response is ignored; on a
// worker script it governs the worker realm).
function workerBootScript(bpv) {
  // The boot is shipped base64+eval with NO semicolon in the prefix
  // (q-bunproxy-promo-0057): Photopea parses its own bundle text as a
  // string table, and the plain prepended boot shifted that table --
  // home-screen buttons rendered boot fragments ("var base",
  // "if(abs.origin...") instead of labels, layout collapsed. Measured:
  // proxied pp/ext/DBS bundles were byte-identical to direct once the
  // boot prefix was stripped, so the prefix was the only delta. A
  // semicolon-free block prefix keeps segment indices intact. The bpv
  // stays plain text outside the encoding so the client-side
  // BP_BOOT.replace("__BPV__", ...) keeps working.
  const boot = "(()=>{try{" +
  "var g=globalThis;if(g.__bpWorkerBoot||typeof document!==\"undefined\")return;" +
  "var dw=typeof DedicatedWorkerGlobalScope!==\"undefined\"&&g instanceof DedicatedWorkerGlobalScope;" +
  "var sw=typeof SharedWorkerGlobalScope!==\"undefined\"&&g instanceof SharedWorkerGlobalScope;" +
  "var classic=typeof importScripts===\"function\"&&typeof ServiceWorkerGlobalScope===\"undefined\";" +
  "if(!dw&&!sw&&!classic)return;var loc=g.location;if(!loc)return;" +
  "var target=g.__bpBaseOverride||new URLSearchParams(loc.search).get(\"__proxy_target__\");if(!target)return;" +
  "if(!/^https?:$/.test(loc.protocol)&&!g.__bpBaseOverride)return;" +
  "var base;try{base=new URL(target)}catch(e){return}g.__bpWorkerBoot=1;" +
  // BC suffix must be the PAGE origin, not the worker script origin:
  // a CDN-hosted worker script would otherwise suffix with the CDN
  // origin and split-brain from the page realm (pi review q-0061).
  // Page passes its origin via __bpBaseOverride (blob workers) or
  // __bp_page_origin (proxified script workers, set in bpWorkerUrl
  // and propagated to nested workers in wrapCtor below).
  "var po;try{po=g.__bpBaseOverride?new URL(g.__bpBaseOverride).origin:(new URLSearchParams(loc.search).get(\"__bp_page_origin\")||base.origin)}catch(e){po=base.origin}g.__bpPageOrigin=po;" +
  "var BPV=g.__bpBpv;" +
  "var px=function(u){if(u==null)return u;var s=String(u);" +
  "if(/^(data:|blob:|about:|javascript:)/i.test(s))return s;" +
  "try{var abs;" +
  "if(/^https?:\\/\\//i.test(s)){abs=new URL(s);" +
  "if(abs.origin===loc.origin){if(abs.pathname===\"/proxy\"||abs.pathname.indexOf(\"/proxy/\")===0)return s;" +
  "if(/^\\/[^\\/]+$/.test(abs.pathname))return (/^https?:$/.test(loc.protocol)?\"\":loc.origin)+abs.pathname+abs.search;" +
  "abs=new URL(abs.pathname+abs.search,base);}}" +
  "else if(s.indexOf(\"//\")===0){abs=new URL(base.protocol+s);}" +
  "else{abs=new URL(s,base);}" +
  "var stamp=/\\.(js|mjs|css)$/i.test(abs.pathname)||/\\/_\\/(js|ss)\\//.test(abs.pathname)?\"&bpv=\"+BPV:\"\";" +
  "var path=/\\/_\\/(js|ss)\\//.test(abs.pathname)?\"/proxy\"+abs.pathname:\"/proxy\";" +
  "return (/^https?:$/.test(loc.protocol)?\"\":loc.origin)+path+\"?__proxy_target__=\"+encodeURIComponent(abs.href)+stamp;" +
  "}catch(e){return s}};" +
  "if(typeof importScripts===\"function\"){var oi=importScripts;g.importScripts=function(){return oi.apply(null,[].map.call(arguments,px));};}" +
  "g.__bpDynImport=function(u,o){var s=String(u);var t=/^(https?:)?\\/\\//i.test(s)||s.charAt(0)===\"/\"||s.indexOf(\"./\")===0||s.indexOf(\"../\")===0?px(s):s;return o!==undefined?import(t,o):import(t);};" +
  "if(typeof g.fetch===\"function\"){var of=g.fetch.bind(g);g.fetch=function(input,init){" +
  "if(typeof input===\"string\"||input instanceof URL)return of(px(input),init);" +
  "if(input&&typeof input.url===\"string\"){try{return of(new Request(px(input.url),input),init);}catch(e){}}" +
  "return of(input,init);};}" +
  "if(typeof g.XMLHttpRequest===\"function\"){var ox=g.XMLHttpRequest.prototype.open;" +
  "g.XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(u);return ox.apply(this,arguments);};}" +
  "var wrapCtor=function(name){var O=g[name];if(typeof O!==\"function\")return;" +
  "var W=function(u,o){var wu=px(u);if((name===\"Worker\"||name===\"SharedWorker\")&&typeof wu===\"string\"&&wu.indexOf(\"/proxy\")>=0&&wu.indexOf(\"__bp_page_origin=\")<0)wu+=(wu.indexOf(\"?\")>=0?\"&\":\"?\")+\"__bp_page_origin=\"+encodeURIComponent(po);return o!==undefined?new O(wu,o):new O(wu);};W.prototype=O.prototype;g[name]=W;};" +
  "wrapCtor(\"Worker\");wrapCtor(\"SharedWorker\");wrapCtor(\"EventSource\");" +
  "if(typeof g.BroadcastChannel===\"function\"){var obc=g.BroadcastChannel;var BC=function(n){return new obc(String(n)+\"@\"+po);};BC.prototype=obc.prototype;g.BroadcastChannel=BC;}" +
  "if(typeof g.WebSocket===\"function\"){var ow=g.WebSocket;var WS=function(u,pr){var s=String(u);" +
  "try{var abs=new URL(s,base);if(/^wss?:$/.test(abs.protocol)&&abs.host!==loc.host){" +
  "var http=(abs.protocol===\"wss:\"?\"https:\":\"http:\")+\"//\"+abs.host+abs.pathname+abs.search;" +
  "s=(loc.protocol===\"https:\"?\"wss://\":\"ws://\")+loc.host+\"/proxy?__proxy_target__=\"+encodeURIComponent(http);}}catch(e){}" +
  "return pr!==undefined?new ow(s,pr):new ow(s);};" +
  "WS.prototype=ow.prototype;WS.CONNECTING=0;WS.OPEN=1;WS.CLOSING=2;WS.CLOSED=3;g.WebSocket=WS;}" +
  "if(g.navigator&&typeof g.navigator.sendBeacon===\"function\"){var ob=g.navigator.sendBeacon.bind(g.navigator);" +
  "try{g.navigator.sendBeacon=function(u,d){return ob(px(u),d);};}catch(e){}}" +
  "}catch(e){}})();";
  return "{eval((globalThis.__bpBpv=\"" + bpv + "\",atob(\"" + btoa(boot) + "\")))}\n";
}
var ContentRewriter = class {
  static {
    __name(this, "ContentRewriter");
  }
  static async transform(res, targetUrl, bpv, isTopDoc = false, secDest = null) {
    // Redirect rewrite: with redirect:"manual" the upstream 3xx used to be
    // passed through untouched, so the browser followed Location OUTSIDE
    // the proxy (google.com/sorry, googlevideo, m->desktop, ...). Rewrite
    // Location to a proxied URL resolved against the target, keeping the
    // status and other headers. (q-bunproxy-promo-0018)
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("Location");
      if (location) {
        const { headers } = HeaderManager.prepareResponse(res.headers, res.status, "no-store", null, targetUrl);
        // Self-host redirect unwrap (q-bunproxy-promo-0078): Anubis
        // pass-challenge redirects to the redir URL the browser saw,
        // i.e. this proxy's virtual path (bunproxy.../pub/...).
        // Proxifying that verbatim made the target a self-host URL
        // and the self-target guard answered 400 (kernel measured).
        // A self-host Location is really the upstream path on the
        // current target origin; a self /proxy Location unwraps to
        // its embedded target.
        let loc = location;
        try {
          const lu = new URL(location, targetUrl);
          if (["bunproxy.s0u7a.f5.si", "proxy.s0u7a.f5.si", "go.s0u7a.f5.si", "web.s0u7a.f5.si", "bunproxy.s0u7a.net"].includes(lu.hostname)) {
            const inner = lu.searchParams.get(CONFIG.PARAM_TARGET) || lu.searchParams.get(CONFIG.PARAM_FALLBACK);
            loc = (lu.pathname === CONFIG.PATH_PROXY && inner)
              ? inner
              : new URL(targetUrl).origin + lu.pathname + lu.search + lu.hash;
          }
        } catch {}
        headers.set("Location", UrlManager.proxify(loc, targetUrl));
        return new Response(res.body, { status: res.status, headers });
      }
    }
    const contentType = (res.headers.get("Content-Type") || "").toLowerCase();
    if (contentType.includes("manifest+json") || /\/(manifest\.json|[^/]*\.webmanifest)(\?|$)/.test(targetUrl)) {
      // Web app manifest: icons[].src etc. are absolute URLs the browser
      // fetches directly (GitHub apple-touch-icon from
      // github.githubassets.com, measured 2026-12-10 q-bunproxy-promo-0032).
      // Rewrite URL fields to proxied self URLs.
      try {
        const manifest = JSON.parse(await res.clone().text());
        const rwIcons = (arr) => { if (Array.isArray(arr)) for (const i of arr) if (i && typeof i.src === "string") i.src = UrlManager.proxify(i.src, targetUrl); };
        rwIcons(manifest.icons); rwIcons(manifest.screenshots);
        if (Array.isArray(manifest.shortcuts)) for (const sc of manifest.shortcuts) rwIcons(sc && sc.icons);
        for (const k of ["start_url", "scope"]) if (typeof manifest[k] === "string") manifest[k] = UrlManager.proxify(manifest[k], targetUrl);
        const { headers } = HeaderManager.prepareResponse(res.headers, res.status, "no-store", null, targetUrl);
        headers.set("Content-Type", "application/manifest+json");
        return new Response(JSON.stringify(manifest), { status: res.status, headers });
      } catch { /* fall through to passthrough */ }
    }
    if (contentType.includes("text/html")) {
      return this.rewriteHtml(res, targetUrl, isTopDoc);
    } else if ((contentType.includes("javascript") || contentType.includes("x-javascript")) && secDest === "empty") {
      // XHR/fetch-read .js is data, not a script (q-bunproxy-promo-0065):
      // Photopea loads code/lang/25.js via XHR and parses the body as a
      // bracket-table text; the JS boot prefix rewriteJs prepends broke
      // the language table, leaving init stuck on "Loading" with dialog
      // definitions missing. Script/worker/module loads carry
      // Sec-Fetch-Dest script/worker and still get the rewrite; an
      // empty dest means the page reads the bytes itself, so serve
      // them untouched.
      const { headers } = HeaderManager.prepareResponse(res.headers, res.status, null, null, targetUrl);
      return new Response(res.body, { status: res.status, headers });
    } else if (contentType.includes("text/css") || contentType.includes("javascript") || contentType.includes("x-javascript")) {
      const out = contentType.includes("text/css") ? await this.rewriteCss(res, targetUrl, bpv) : await this.rewriteJs(res, targetUrl, bpv);
      // Remember the asset directory so root-level chunk requests with
      // no Referer, and client-side asset URL remapping, can resolve
      // against it (GitHub chunks live on github.githubassets.com/assets,
      // not the page origin). Last-writer-wins heuristic; only consulted
      // for requests that would otherwise fail.
      try {
        const dir = new URL(".", targetUrl).href;
        // Skip root dirs and file-like segments (CF beacon serves
        // .../beacon.min.js/v<hash>, whose "directory" poisoned bp_base).
        // Skip tag/analytics/chat hosts too (q-bunproxy-promo-0105):
        // an injected gtm.js response overwriting bp_base with
        // googletagmanager.com/gtag/ re-rooted united.com's root
        // chunks there and 404d the whole SPA.
        if (new URL(dir).pathname === "/" || /\.(js|css|mjs)\//.test(new URL(dir).pathname) ||
            bpIsTagHost(new URL(dir).hostname)) return out;
        const headers = new Headers(out.headers);
        headers.append("Set-Cookie", `bp_base=${encodeURIComponent(dir)}; Path=/; SameSite=Lax`);
        return new Response(out.body, { status: out.status, headers });
      } catch { return out; }
    }
    const { headers } = HeaderManager.prepareResponse(res.headers, res.status, null, null, targetUrl);
    return new Response(res.body, { status: res.status, headers });
  }
  static async rewriteHtml(res, targetUrl, isTopDoc = false) {
    const { headers, initCookies } = HeaderManager.prepareResponse(res.headers, res.status, "no-store", null, targetUrl);
    // Block direct script/connect leaks that rewriting cannot reach, notably
    // the Cloudflare Web Analytics beacon auto-injected by the edge AFTER
    // this Worker responds (static.cloudflareinsights.com, measured direct
    // 2026-12-10 q-bunproxy-promo-0029; zone auto_install could not be
    // disabled via OAuth API: PATCH rum/site_info 405). Proxied resources
    // are rewritten to this origin, so 'self' keeps them working.
    // connect-src has no ws:/wss: scheme allowance: that permitted direct
    // WebSockets to any host (q-bunproxy-promo-0032). The client script
    // rewrites WebSocket URLs to this origin and the Worker forwards the
    // upgrade, so 'self' suffices. img-src 'self' closes direct icon/img
    // leaks rewriting cannot reach (manifest icons, see transform).
    // worker-src data: : data: workers have no network and worker fetch
    // inherits this CSP, so allowing them cannot leak direct (measured
    // blocked 2026-12-10 q-bunproxy-promo-0034, blob: already allowed).
    headers.set("Content-Security-Policy", "script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data:; worker-src 'self' blob: data:; img-src 'self' data: blob:; connect-src 'self' blob: data:");
    const buffer = await res.arrayBuffer();
    // Seed bp_base from the HTML itself (q-bunproxy-promo-0042): root-level
    // assets rewritten against the page origin (github.com/fallback-*.webp,
    // *.module.css) 404 because the real files live in the bundle directory
    // (github.githubassets.com/assets/). The fetch handler retries such
    // 404s under bp_base, but that cookie was only set by JS/CSS responses
    // and edge-cache hits strip Set-Cookie (q-0037), so it was often absent
    // when the lazy assets fired. The HTML already names the bundle
    // directory in its absolute script/css URLs; seed the cookie with the
    // most frequent such directory before any subresource loads.
    try {
      const htmlText = isTopDoc ? new TextDecoder().decode(buffer) : "";
      const dirCounts = new Map();
      for (const m of htmlText.matchAll(/https?:\/\/[^\s"'<>]+?\.(?:js|css|mjs)(?:\?[^\s"'<>]*)?/gi)) {
        try {
          const dir = new URL(".", m[0]).href;
          const dp = new URL(dir).pathname;
          // Tag/analytics/chat dirs are never the bundle dir
          // (q-bunproxy-promo-0105); seeding one poisons bp_b.
          if (dp === "/" || /\.(js|css|mjs)\//.test(dp) ||
              bpIsTagHost(new URL(dir).hostname)) continue;
          dirCounts.set(dir, (dirCounts.get(dir) || 0) + 1);
        } catch {}
      }
      let bestDir = "", bestCount = 0;
      for (const [dir, count] of dirCounts) if (count > bestCount) { bestDir = dir; bestCount = count; }
      if (bestDir) {
        headers.append("Set-Cookie", `bp_base=${encodeURIComponent(bestDir)}; Path=/; SameSite=Lax`);
        try {
          headers.append("Set-Cookie", `bp_b_${bpPathHash(new URL(targetUrl).origin)}=${Date.now()}.${encodeURIComponent(bestDir)}; Path=/; SameSite=Lax`);
        } catch {}
      }
    } catch {}
    // Remember the page target for virtual-path reloads
    // (q-bunproxy-promo-0053): the client guard replaceStates the
    // visible URL to the upstream path, so a reload arrives as
    // /monaco-editor/ with no __proxy_target__ and no Referer target.
    // bp_page names the last HTML page served; resolveTarget uses it
    // only for navigation requests (or an exact pathname match), so
    // asset fallback heuristics are untouched.
    try {
      if (isTopDoc) {
        headers.append("Set-Cookie", `bp_page=${encodeURIComponent(targetUrl)}; Path=/; SameSite=Lax`);
        const pageUrl = new URL(targetUrl);
        if (pageUrl.pathname !== "/" && !bpIsChallengePath(pageUrl.pathname) && pageUrl.pathname.length <= 512 &&
            !/[;,\s]/.test(pageUrl.pathname))
          headers.append("Set-Cookie", `bp_p_${bpPathHash(pageUrl.pathname)}=${encodeURIComponent(pageUrl.origin)}; Path=${pageUrl.pathname}; SameSite=Lax`);
      }
    } catch {}
    // Boot scripts (s_override + initial cookies + original-name
    // mirror, q-bunproxy-promo-0078). Normally prepended into <head>;
    // headless pages (salsa /.internal/challenge.html has no <head>
    // at all, so the head handler never fired and neither s_override
    // nor the pow_challenge mirror reached the page) get them
    // string-injected at the transform below.
    const bootScripts = (() => {
      const cookieData = JSON.stringify(initCookies);
      const scriptSrc = `${CONFIG.PATH_SCRIPT}?v=${overrideVersion()}&${CONFIG.PARAM_TARGET}=${encodeURIComponent(targetUrl)}`;
      const mirror = [];
      for (const raw of initCookies) {
        if (/(?:^|;)\s*httponly(?:\s*;|\s*$)/i.test(raw)) continue;
        const pair = raw.split(";")[0];
        const eq = pair.indexOf("=");
        if (eq <= 0) continue;
        const n = pair.slice(0, eq).trim(), v = pair.slice(eq + 1).trim();
        if (!n || n.startsWith("bp_") || /[;\s\u0000-\u001f\u007f]/.test(n + v)) continue;
        const ma = raw.match(/(?:^|;)\s*max-age\s*=\s*(-?\d+)/i);
        const ex = raw.match(/(?:^|;)\s*expires\s*=\s*([^;]+)/i);
        const dead = !!(ma ? Number(ma[1]) <= 0
          : (ex && Date.parse(ex[1]) <= Date.now()));
        // Mirror under the cookie's real Path (q-bunproxy-promo-0082):
        // Path=/ collapsed same-name cookies on different Paths in
        // document.cookie and made path-scoped deletion kill the
        // root entry. Default-path is this page's target pathname.
        const pms = [...raw.matchAll(/(?:^|;)\s*path\s*=\s*([^;]*)/gi)];
        let cpath = pms.length ? pms[pms.length - 1][1].trim().replace(/^"(.*)"$/, "$1") : "";
        if (!cpath.startsWith("/")) {
          try { cpath = bpDefaultCookiePath(new URL(targetUrl).pathname); }
          catch { cpath = "/"; }
        }
        if (/[;\s\u0000-\u001f\u007f]/.test(cpath)) continue;
        // Oversized cookies the bridge cannot carry (>3800B encoded)
        // keep the legacy Path=/ mirror so plain passthrough still
        // reaches upstream on /proxy requests (pi audit q-0082);
        // path separation for them stays jar-only.
        if (encodeURIComponent(v).length + n.length > 3800) cpath = "/";
        mirror.push([n, dead ? "" : v, dead, cpath]);
      }
      const mirrorJs = mirror.length
        ? `<script>try{var M=${JSON.stringify(mirror)};M.forEach(function(c){if(c[3]!=="/"&&!M.some(function(d){return d[0]===c[0]&&d[3]==="/"}))document.cookie=c[0]+"=; Path=/; SameSite=Lax; Max-Age=0"});M.forEach(function(c){document.cookie=c[0]+"="+c[1]+"; Path="+c[3]+"; SameSite=Lax"+(c[2]?"; Max-Age=0":"")})}catch(e){}<\/script>`
        : "";
      return `<script src="${scriptSrc}"><\/script>` +
        `<script>window.__INITIAL_COOKIES__ = ${cookieData};<\/script>` + mirrorJs;
    })();
    let rewriter = new HTMLRewriter();
    rewriter.on("meta", {
      element(el) {
        if (el.getAttribute("http-equiv")?.toLowerCase() === "content-security-policy") el.remove();
      }
    });
    const stripHandler = {
      element(el) {
        el.removeAttribute("integrity");
        // Preload credentials (q-bunproxy-promo-0049): stripping
        // crossorigin from <link rel=preload/modulepreload> made the
        // preload fetch use same-origin credentials while the actual
        // script/module/font fetch is CORS-anonymous, so the browser
        // discarded the preload and fetched twice (GitHub script+font
        // warnings, measured 2026-12-11). The proxified URL is
        // same-origin and responses carry ACAO:*, so pinning
        // crossorigin="anonymous" on preloads matches the real fetch
        // without the use-credentials + ACAO:* invalid combination
        // that stripping protects script/link tags from.
        // Only where the real fetch is CORS-anonymous: the original
        // tag carried crossorigin, or module/font fetches which are
        // anonymous by spec. Pinning image preloads too broke their
        // match with no-cors <img> fetches (webp warnings measured
        // 2026-12-11 q-bunproxy-promo-0049 first deploy).
        const rel = (el.getAttribute("rel") || "").toLowerCase().split(/\s+/);
        const corsFetch = el.getAttribute("crossorigin") !== null ||
          rel.includes("modulepreload") ||
          (el.getAttribute("as") || "").toLowerCase() === "font";
        if ((rel.includes("preload") || rel.includes("modulepreload")) && corsFetch)
          el.setAttribute("crossorigin", "anonymous");
        else el.removeAttribute("crossorigin");
      }
    };
    // Server-side rewrite of resource URLs (fix for Wikipedia CSS).
    // The client script's MutationObserver cannot reliably rewrite
    // parser-driven resources: the browser starts fetching a stylesheet
    // as soon as it parses <link>, before the observer callback runs,
    // so a root-relative href like /w/load.php was fetched from the
    // proxy origin (400) instead of through the proxy. Rewriting here
    // makes the delivered HTML already carry proxied URLs.
    // HTMLRewriter's getAttribute returns the RAW attribute text, with
    // HTML entities still encoded (e.g. href="/w/load.php?lang=en&amp;modules=..."
    // comes back with a literal "&amp;"). Encoding that verbatim would
    // double-encode ("...%26amp%3Bmodules=...") and upstream would see a
    // parameter named "amp;modules" instead of "modules" (ResourceLoader
    // then returns its 196-byte "no modules" stub). Decode entities first.
    const decodeEntities = (s) => s.replace(/&amp;/gi, "&").replace(/&#0*38;/g, "&").replace(/&#x0*26;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#0*39;/g, "'").replace(/&#x0*27;/gi, "'");
    const rewriteUrlAttrs = {
      element(el) {
        ["href", "src"].forEach((attr) => {
          const val = el.getAttribute(attr);
          if (!val) return;
          if (/^(#|javascript:|data:|blob:|mailto:|tel:)/i.test(val)) return;
          // Own boot script string-injected into headless HTML
          // (q-bunproxy-promo-0078): proxifying it resolves against
          // the target directory and the override never loads.
          if (val.startsWith(CONFIG.PATH_SCRIPT + "?") || val === CONFIG.PATH_SCRIPT) return;
          el.setAttribute(attr, UrlManager.proxify(decodeEntities(val), targetUrl));
        });
        const srcset = el.getAttribute("srcset");
        if (srcset) {
          // Same data:-safe candidate parsing as client proxifySrcset
          // (q-bunproxy-promo-0053): split(",") destroys data: URLs
          // such as the "data:,x" feature-test srcset.
          const out = [];
          let rest = srcset.trim();
          let ok = true;
          while (rest) {
            const m = rest.match(/^([^\s]+)(?:\s+(\d+w|\d+h|[\d.]+x))?\s*(?:,|$)/);
            if (!m) { ok = false; break; }
            let url = m[1];
            if (!m[2] && url.endsWith(",") && !/^data:/i.test(url))
              url = url.slice(0, -1);
            out.push((/^(data:|blob:)/i.test(url) ? url
              : UrlManager.proxify(decodeEntities(url), targetUrl)) + (m[2] ? " " + m[2] : ""));
            rest = rest.slice(m[0].length).trim();
          }
          if (ok) el.setAttribute("srcset", out.join(", "));
        }
      }
    };
    const rewriteStyleAttr = {
      element(el) {
        const style = el.getAttribute("style");
        if (style && style.includes("url(")) {
          el.setAttribute("style", style.replace(/url\(\s*['"]?([^'")\s]+)['"]?\s*\)/g, (_, u) => {
            if (/^(data:|blob:)/i.test(u)) return `url("${u}")`;
            return `url("${UrlManager.proxify(decodeEntities(u), targetUrl)}")`;
          }));
        }
      }
    };
    rewriter.on("script", stripHandler).on("link", stripHandler);
    rewriter.on("link", rewriteUrlAttrs).on("script", rewriteUrlAttrs).on("img", rewriteUrlAttrs).on("source", rewriteUrlAttrs).on("iframe", rewriteUrlAttrs).on("video", rewriteUrlAttrs).on("audio", rewriteUrlAttrs).on("embed", rewriteUrlAttrs).on("track", rewriteUrlAttrs).on("use", rewriteUrlAttrs).on("a", rewriteUrlAttrs).on("area", rewriteUrlAttrs).on("object", rewriteUrlAttrs).on("input", rewriteUrlAttrs);
    rewriter.on("*", rewriteStyleAttr);
    // Inline <style> text: @font-face url(...) leaks direct (fonts.gstatic
    // woff2 measured 2026-12-10); external CSS is handled by rewriteCss.
    let styleBuf = "";
    rewriter.on("style", {
      text(t) {
        styleBuf += t.text;
        if (t.lastInTextNode) {
          t.replace(styleBuf.replace(/url\(\s*['"]?([^'")\s]+)['"]?\s*\)/g, (_, u) =>
            /^(data:|blob:)/i.test(u) ? `url("${u}")` : `url("${UrlManager.proxify(decodeEntities(u), targetUrl)}")`), { html: true });
          styleBuf = "";
        } else t.remove();
      }
    });
    // Import maps: bare-specifier URLs live in JSON text, not attributes,
    // so attribute rewriting misses them and the CSP above then blocks the
    // direct module loads (GitHub react/react-dom from
    // github.githubassets.com, measured 2026-12-10 q-bunproxy-promo-0031:
    // 6 CSP violations, hydration dead). Rewrite imports/scopes values to
    // proxied self URLs so modules load under script-src 'self'.
    let importMapBuf = "";
    rewriter.on('script[type="importmap"]', {
      text(t) {
        importMapBuf += t.text;
        if (!t.lastInTextNode) { t.remove(); return; }
        let out = importMapBuf;
        try {
          const map = JSON.parse(importMapBuf);
          const rw = (obj) => { if (obj) for (const k of Object.keys(obj)) if (typeof obj[k] === "string") obj[k] = UrlManager.proxify(obj[k], targetUrl); };
          rw(map.imports);
          if (map.scopes) for (const scope of Object.values(map.scopes)) rw(scope);
          out = JSON.stringify(map);
        } catch {
          out = importMapBuf.replace(/https?:\/\/[^"\s]+/g, (u) => UrlManager.proxify(u, targetUrl));
        }
        t.replace(out, { html: true });
        importMapBuf = "";
      }
    });
    // Inline script dynamic import (q-bunproxy-promo-0054): same seat as
    // rewriteJs, but the import() lives in HTML text. Only JS/module
    // scripts; importmap/JSON blocks keep their own handlers.
    let inlineScriptType = "";
    let inlineScriptBuf = "";
    rewriter.on("script", {
      element(el) { inlineScriptType = (el.getAttribute("type") || "").toLowerCase(); },
      text(t) {
        if (inlineScriptType && inlineScriptType !== "module" &&
            !/javascript|ecmascript/.test(inlineScriptType)) return;
        inlineScriptBuf += t.text;
        if (!t.lastInTextNode) { t.remove(); return; }
        // Static import/export-from specifiers too (q-bunproxy-promo-0057:
        // vscode.dev's inline module does `import{...}from"https://main.
        // vscode-cdn.net/.../workbench.web.main.internal.js"` with no
        // whitespace; it went direct, CSP blocked it, blank page). Same
        // path-like guard as rewriteJs; bare specifiers stay for importmap.
        const isSpec = (u) => /^(\.\/|\.\.\/|\/|https?:\/\/)/.test(u) && !/\s/.test(u);
        const out = inlineScriptBuf
          .replace(/(?<![\w$.])(from|import)\s*['"]([^'"]+)['"]/g, (m, sep, url) =>
            isSpec(url) ? `${sep} "${UrlManager.proxify(url, targetUrl)}"` : m)
          .replace(/(?<![\w$.])import\s*\(/g, "__bpDynImport(");
        t.replace(out, { html: true });
        inlineScriptBuf = "";
      }
    });
    rewriter.on("head", {
      element(el) { el.prepend(bootScripts, { html: true }); }
    });
    rewriter.on("form", {
      element(el) {
        const action = el.getAttribute("action");
        if (!action) return;
        let absoluteAction = action;
        try {
          absoluteAction = new URL(action, targetUrl).href;
        } catch {
        }
        const method = (el.getAttribute("method") || "GET").toUpperCase();
        if (method === "GET") {
          el.setAttribute("action", CONFIG.PATH_PROXY);
          el.prepend(`<input type="hidden" name="${CONFIG.PARAM_TARGET}" value="${absoluteAction}" />`, { html: true });
        } else {
          el.setAttribute("action", `${CONFIG.PATH_PROXY}?${CONFIG.PARAM_TARGET}=${encodeURIComponent(absoluteAction)}`);
        }
      }
    });
    let body = buffer;
    try {
      const text = new TextDecoder().decode(buffer);
      if (!/<head[\s>]/i.test(text)) {
        const dt = text.match(/^\s*<!doctype[^>]*>/i);
        body = dt ? text.slice(0, dt[0].length) + bootScripts + text.slice(dt[0].length)
                  : bootScripts + text;
      }
    } catch {}
    return rewriter.transform(new Response(body, { headers, status: res.status }));
  }
  static async rewriteCss(res, targetUrl, bpv) {
    const text = await res.text();
    // @import "x.css" string form as well as url(): the string form was
    // left relative, resolving against the proxy origin unproxied and
    // unstamped (q-bunproxy-promo-0047).
    const rewritten = text
      .replace(/@import\s+(['"])([^'"]+)\1/g, (_, q, url) => `@import "${UrlManager.proxify(url, targetUrl)}"`)
      .replace(/url\(\s*['"]?([^'")\s]+)['"]?\s*\)/g, (_, url) => {
        // CSS-escaped URLs (https\:\\/\\/host\\.example\\/x.woff) must
        // be unescaped first or proxify resolves them as relative paths
        // against the page origin (q-bunproxy-promo-0059, vscode seti).
        return `url("${UrlManager.proxify(url.replace(/\\(.)/g, "$1"), targetUrl)}")`;
      });
    const { headers } = HeaderManager.prepareResponse(res.headers, res.status, "asset", bpv, targetUrl);
    return new Response(rewritten, { status: res.status, headers });
  }
  static async rewriteJs(res, targetUrl, bpv) {
    const text = await res.text();
    // Only genuine ESM specifiers: keyword not preceded by an identifier
    // char or dot (ja("Array.from", ...) in YouTube's ES5 ytembeds bundle
    // matched the old /(from|import\s+)\s*['"]/ and swallowed code up to
    // the next quote, breaking the whole script with a SyntaxError),
    // whitespace between keyword and quote, and a path-like specifier.
    const isSpecifier = (u) => /^(\.\/|\.\.\/|\/|https?:\/\/)/.test(u) && !/\s/.test(u);
    // \s* not \s+: minified ESM writes from"https://..." with no space
    // (vscode.dev workbench, q-bunproxy-promo-0057).
    let rewritten = text.replace(/(?<![\w$.])(from|import)\s*['"]([^'"]+)['"]/g, (match, sep, url) => {
      return isSpecifier(url) ? `${sep} "${UrlManager.proxify(url, targetUrl)}"` : match;
    });
    rewritten = rewritten.replace(/(?<![\w$.])import\s*\(\s*['"]([^'"]+)['"]\s*\)/g, (match, url) => {
      return isSpecifier(url) ? `import("${UrlManager.proxify(url, targetUrl)}")` : match;
    });
    // Non-literal dynamic import (q-bunproxy-promo-0054: Pyodide console
    // import(indexURL + "pyodide.mjs") went direct to jsDelivr and CSP
    // blocked it, terminal never started). Route every remaining
    // import( through the guard's __bpDynImport, which proxifies
    // absolute/root/relative specifiers at runtime and passes bare
    // specifiers (importmap) through untouched.
    rewritten = rewritten.replace(/(?<![\w$.])import\s*\(/g, "__bpDynImport(");
    // Worker-realm guard + CSP backstop (q-bunproxy-promo-0050, see
    // workerBootScript). The CSP mirrors the HTML one; on a document
    // script response browsers ignore it, on a worker script it
    // governs the worker realm (absolute dynamic import() and any
    // unwrapped path stay self-only instead of leaking direct).
    // import.meta.url points at the /proxy URL, so new URL("../web/x",
    // import.meta.url) collapses onto the proxy origin and loses the
    // upstream directory (pdf.js viewer q-bunproxy-promo-0051: worker,
    // locale .ftl and the default PDF all 404d that way). Substitute
    // the upstream target URL: relative resolutions become upstream
    // absolute, which the page/worker guards then proxify.
    rewritten = rewritten.replace(/(?<![\w$.])import\.meta\.url(?![\w$])/g, JSON.stringify(targetUrl));
    rewritten = workerBootScript(rewriteVersion()) + rewritten;
    const { headers } = HeaderManager.prepareResponse(res.headers, res.status, "asset", bpv, targetUrl);
    headers.set("Content-Security-Policy", "script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data:; worker-src 'self' blob: data:; connect-src 'self' blob: data:; img-src 'self' data: blob:");
    return new Response(rewritten, { status: res.status, headers });
  }
};
// Rewrite-logic version (q-bunproxy-promo-0047): FNV-1a over the source
// of every function that shapes a rewritten JS/CSS body, plus the CONFIG
// values they close over. Any deploy that changes the rewrite changes
// bpv automatically -- no manual version string to forget (the failure
// mode q-0040 removed for s_override). Embedded into CLIENT_SCRIPT
// below, so overrideVersion()'s body hash moves with it and a stale
// cached client script can never keep stamping an old bpv.
function rewriteVersion() {
  const parts = [ContentRewriter.rewriteJs, ContentRewriter.rewriteCss,
    UrlManager.proxify, UrlManager.wrap, workerBootScript].map((f) => String(f));
  parts.push(CONFIG.PATH_PROXY, CONFIG.PARAM_TARGET, CONFIG.PARAM_BPV);
  const text = parts.join("\0");
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return "bp" + h.toString(16).padStart(8, "0");
}
var CLIENT_SCRIPT = `
(function() {
    const CFG = {
        PARAM: "${CONFIG.PARAM_TARGET}",
        PARAM_FALLBACK: "${CONFIG.PARAM_FALLBACK}",
        COOKIE_KEY_REQ: "${CONFIG.HEADER_REQ_COOKIE}",
        COOKIE_KEY_RES: "${CONFIG.HEADER_RES_COOKIE}",
        TARGET_KEY_RES: "${CONFIG.HEADER_RES_TARGET}",
        PROXY_PATH: "${CONFIG.PATH_PROXY}",
        BPV: "${rewriteVersion()}"
    };
    const BP_BOOT = ${JSON.stringify(workerBootScript("__BPV__"))};
    
    // --- Context Setup ---
    let currentTarget = "";
    try {
        // Current target passed via query param to this script
        const src = document.currentScript && document.currentScript.getAttribute("src");
        if (src) {
            const u = new URL(src, window.location.href);
            currentTarget = u.searchParams.get(CFG.PARAM) || sessionStorage.getItem("p_target");
        }
        if (currentTarget) sessionStorage.setItem("p_target", currentTarget);
    } catch(e) {}

    // Virtual pathname (q-bunproxy-promo-0053): a proxied page lives at
    // /proxy?__proxy_target__=<upstream>, so location.pathname is always
    // "/proxy" and location.search is the proxy param, not the site's.
    // Client routers read exactly those: Monaco's official site compares
    // new URL("./", location.href).pathname ("/") with
    // location.pathname ("/proxy"), every route misses, and it renders
    // "Page does not exist" (measured 2026-12-11). Relative URLs the
    // site resolves against location also lose their directory
    // (Monaco's AMD loader requested /node_modules/monaco-editor/...
    // instead of /monaco-editor/node_modules/... -> 404 x8). Rewrite
    // the visible URL to the upstream path+search+hash with
    // replaceState before site scripts run: pathname/search/hash and
    // relative resolution become the site's own, while every hooked
    // fetch/XHR/element URL still proxifies against currentTarget.
    // Root targets (pathname "/") ARE virtualized since
    // q-bunproxy-promo-0107: without it, root SPAs (united.com)
    // routed on location.pathname "/proxy" and rendered their 404
    // page. "/" is also the BunProxy landing page, so the guard
    // plants a bp_root=<origin> cookie while the current target is
    // a root (bpRootMark, synced from the history hooks), and the
    // server recovers a root reload only for a same-origin
    // navigation carrying that marker (bpRootReloadTarget);
    // typed/external arrivals and the landing page itself (whose
    // response clears the marker) keep landing on the landing page.
    // Reload of a non-root virtual path is recovered server-side
    // via the bp_page cookie (see resolveTarget). location.origin/host stay the proxy's --
    // that part cannot be virtualized without breaking same-origin
    // resource loading, and origin-built API URLs are already remapped
    // by proxify.
    function bpPathHash(p) {
        let h = 0x811c9dc5;
        for (let i = 0; i < p.length; i++) { h ^= p.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
        return ("0000000" + h.toString(16)).slice(-8);
    }
    function bpPageCookie() {
        try {
            if (!currentTarget) return;
            const p = window.location.pathname;
            if (p === "/" || p === CFG.PROXY_PATH || p.startsWith(CFG.PROXY_PATH + "/")) return;
            if (p.length > 512 || p.indexOf(";") >= 0 || p.indexOf(",") >= 0 || p.indexOf(" ") >= 0) return;
            if (p.indexOf("/.within.website/") === 0 || p.indexOf("/.internal/") === 0) return;
            document.cookie = "bp_p_" + bpPathHash(p) + "=" +
                encodeURIComponent(new URL(currentTarget).origin) + "; Path=" + p + "; SameSite=Lax";
        } catch(e) {}
    }
    function bpVirtualUrl(u) {
        try {
            const t = new URL(u);
            return t.pathname + t.search + t.hash;
        } catch(e) { return ""; }
    }
    // Root marker (q-bunproxy-promo-0107): while the current target
    // is a root, bp_root names its origin so the server can tell a
    // reload of the virtualized "/" from a landing-page visit
    // (bpRootReloadTarget). Synced on every target change; cleared
    // as soon as the target leaves the root, and by serveRoot.
    function bpRootMark(u) {
        try {
            const t = new URL(u);
            if (t.pathname === "/") {
                document.cookie = "bp_root=" + encodeURIComponent(t.origin) +
                    "; Path=/; SameSite=Lax; Secure; Max-Age=28800";
            } else {
                document.cookie = "bp_root=; Path=/; Max-Age=0; SameSite=Lax";
            }
        } catch(e) {}
    }
    try {
        if (currentTarget &&
            (window.location.pathname === CFG.PROXY_PATH ||
             window.location.pathname.startsWith(CFG.PROXY_PATH + "/"))) {
            const v = bpVirtualUrl(currentTarget);
            if (v) { history.replaceState(history.state, "", v); bpPageCookie(); bpRootMark(currentTarget); }
            // One-shot-reload arming (q-bunproxy-promo-0108): a root
            // target boots its SPA at the virtual "/", which is not a
            // real route for locale-redirecting sites (upstream "/"
            // would 302 to a locale path; the proxy serves the root
            // shell with 200), so the router latches its notfound
            // route and a later pushState to the locale path never
            // re-runs initial route resolution. Remember the root
            // boot; bpSetTarget reloads once on the first transition
            // to a non-root path, re-booting the SPA at that path via
            // the bp_p_/bp_page Document recovery (the manually
            // verified reload path). Root SPAs that stay on "/"
            // (Squoosh) never transition and are untouched.
            try {
                if (new URL(currentTarget).pathname === "/") {
                    sessionStorage.setItem("bp_root_boot", "1");
                    sessionStorage.removeItem("bp_root_reloaded");
                }
            } catch(e) {}
        } else if (currentTarget && window.location.pathname === "/") {
            // Recovered root load (server-side bpRootReloadTarget):
            // the visible pathname is already "/", so the branch above
            // is skipped -- replant the marker anyway, or a marker
            // cleared by another tab makes the next reload land on
            // the landing page (pi review q-0107 P1, disposed q-0108).
            bpRootMark(currentTarget);
        }
    } catch(e) {}
    // History hooks: an SPA router pushing its own absolute upstream
    // URL (https://github.com/...) would throw a cross-origin
    // SecurityError, and pushing a server-rewritten /proxy?... href
    // would put pathname back to /proxy and break the router it just
    // navigated. Virtualize both forms to the upstream path, and keep
    // currentTarget tracking the route so relative proxify resolution
    // follows SPA navigation. Relative/path-only pushes already
    // resolve against the virtual path and pass through unchanged.
    try {
        const origPushState = history.pushState.bind(history);
        const origReplaceState = history.replaceState.bind(history);
        const bpSetTarget = function(u) {
            currentTarget = u;
            bpRootMark(u);
            try { sessionStorage.setItem("p_target", u); } catch(e) {}
            // One-shot reload on first root->non-root transition
            // (armed at guard time, see bp_root_boot): re-boot the
            // SPA at its locale path instead of leaving it on the
            // notfound route it latched at "/" (q-0108).
            try {
                if (new URL(u).pathname !== "/" &&
                    sessionStorage.getItem("bp_root_boot") === "1" &&
                    !sessionStorage.getItem("bp_root_reloaded")) {
                    sessionStorage.setItem("bp_root_reloaded", "1");
                    // Deferred: bpSetTarget runs inside bpHistUrl,
                    // BEFORE the wrapper applies the push/replace, so
                    // an immediate reload would reload the still-"/"
                    // visible URL -- and bpRootMark above has just
                    // cleared bp_root, so the server would serve the
                    // landing page (measured q-0108 first deploy).
                    // After the wrapper returns, the visible URL is
                    // the locale path and bpPageCookie has planted
                    // bp_p_, so the reload re-boots via Document
                    // recovery at that path.
                    setTimeout(function() { try { location.reload(); } catch(e) {} }, 50);
                }
            } catch(e) {}
        };
        const bpHistUrl = function(url) {
            if (url == null || url === "") return url;
            try {
                const abs = new URL(String(url), window.location.href);
                const inner = abs.searchParams.get(CFG.PARAM);
                if (abs.origin === window.location.origin && inner) {
                    const v = bpVirtualUrl(inner);
                    if (v) { bpSetTarget(inner); return v; }
                    return url;
                }
                if (/^https?:$/.test(abs.protocol) &&
                    abs.origin !== window.location.origin &&
                    currentTarget &&
                    abs.origin === new URL(currentTarget).origin) {
                    const v = bpVirtualUrl(abs.href);
                    if (v) { bpSetTarget(abs.href); return v; }
                    return url;
                }
                if (abs.origin === window.location.origin && currentTarget &&
                    abs.pathname !== CFG.PROXY_PATH &&
                    !abs.pathname.startsWith(CFG.PROXY_PATH + "/")) {
                    bpSetTarget(new URL(currentTarget).origin + abs.pathname + abs.search);
                }
            } catch(e) {}
            return url;
        };
        history.pushState = function(state, title, url) {
            const r = origPushState(state, title, bpHistUrl(url));
            bpPageCookie();
            return r;
        };
        history.replaceState = function(state, title, url) {
            const r = origReplaceState(state, title, bpHistUrl(url));
            bpPageCookie();
            return r;
        };
        // Back/forward does not pass through the hooks above:
        // resync currentTarget (and the root marker) to the path
        // the browser actually landed on (pi review q-0107).
        window.addEventListener("popstate", function() {
            try {
                if (!currentTarget) return;
                const o = new URL(currentTarget).origin;
                bpSetTarget(o + window.location.pathname + window.location.search);
                bpPageCookie();
            } catch(e) {}
        });
    } catch(e) {}

    // --- Hardening & Overrides ---
    // Force Bing/etc to use location.replace (hooked) instead of location.href assignment
    try {
        Object.defineProperty(document, "referrer", { get: () => window.location.origin + "/", configurable: true });
    } catch(e) {}
    
    // Kill Service Workers (they bypass proxy): a proxied SW registers
    // with scope=/ on the proxy origin, so it controls every other
    // proxied site, and its fetch handler runs in a realm the hooks
    // below cannot reach, with no CSP on the SW script response
    // (measured Squoosh SW controlling example.com, q-0037).
    // Unregistering on load is not enough (controller persists for
    // that navigation), so register() itself resolves to an inert
    // fake registration; offline/PWA features were already broken
    // by the unregister-on-load behaviour.
    if (navigator.serviceWorker) {
        navigator.serviceWorker.getRegistrations().then(r => r.forEach(reg => reg.unregister()));
        try {
            // active must look activated, not null: vscode.dev checks
            // registration state after register() and threw "Unnexpected
            // service worker state" on the null-active fake (measured
            // q-bunproxy-promo-0057/0059). postMessage is a sink -- code
            // that handshakes with its SW gets silence, which is the
            // same contract as the offline features already being dead.
            const fakeActive = {
                state: "activated",
                scriptURL: window.location.origin + "/sw.js",
                addEventListener: function() {},
                removeEventListener: function() {},
                postMessage: function() {}
            };
            const fakeReg = {
                scope: window.location.origin + "/",
                installing: null, waiting: null, active: fakeActive,
                navigationPreload: {
                    enabled: false,
                    enable: function() { return Promise.resolve(); },
                    disable: function() { return Promise.resolve(); },
                    setHeaderValue: function() { return Promise.resolve(); },
                    getState: function() { return Promise.resolve({ enabled: false }); }
                },
                updateViaCache: "all",
                unregister: function() { return Promise.resolve(true); },
                update: function() { return Promise.resolve(fakeReg); },
                getNotifications: function() { return Promise.resolve([]); },
                addEventListener: function() {},
                removeEventListener: function() {}
            };
            navigator.serviceWorker.register = function(url) {
                try { if (url) fakeActive.scriptURL = new URL(String(url), window.location.href).href; } catch(e) {}
                return Promise.resolve(fakeReg);
            };
            // getRegistration must agree with register()/ready: code
            // that only looks up an existing registration (push,
            // update checks) otherwise gets undefined and throws on
            // .active, or re-registers in a loop. getRegistrations
            // deliberately stays real -- the unregister sweep above
            // needs the actual leftover registrations.
            navigator.serviceWorker.getRegistration = function() {
                return Promise.resolve(fakeReg);
            };
            // ready would otherwise never resolve with no real SW.
            Object.defineProperty(navigator.serviceWorker, "ready", {
                configurable: true,
                get: function() { return Promise.resolve(fakeReg); }
            });
        } catch(e) {}
    }

    // --- Cookie Jar ---
    // Origin-keyed jar (q-bunproxy-promo-0084): buckets are
    // cj3_<effective target origin>, so a cross-origin fetch's
    // Set-Cookie lands in that origin's bucket and is only ever
    // sent back to the same origin. Before this the bucket was the
    // PAGE origin (cj2_<page origin>, q-0082 path-aware entries),
    // so cookies set by origin B while visiting A mixed into A's
    // bucket and went out to any origin whose path matched (the
    // bridge was already origin-separated, q-0081). Entries stay
    // name+SEP+cookiePath inside the bucket; ingest computes the
    // RFC 6265 default-path from the effective target pathname
    // (X-Proxy-Target-Url names the URL that produced the
    // Set-Cookies, q-0082); toHeader sends only path-matching
    // entries, longest Path wins. Domain attributes are ignored,
    // exact origin only, matching the bridge (a Domain=.example.com
    // cookie no longer reaches sibling subdomains via the jar;
    // the bridge never carried it there either).
    // Migration: cj2/cj_ buckets are imported once, only when that
    // origin is the page target (a cross-origin fetch must not
    // pull a possibly mixed legacy bucket into cj3), guarded by a
    // cj3m_<origin> marker so deleted cookies never resurrect
    // from the legacy copy. Existing cj3 entries win over imported
    // ones. The legacy keys are left in place for stale tabs still
    // running the old script; new tabs never read them again.
    const CookieJar = {
        SEP: String.fromCharCode(1),
        key: (origin) => "cj3_" + origin,
        // Effective target {origin, pathname, viaProxy} for a URL.
        // kind "raw": the X-Proxy-Target-Url header value, a bare
        // upstream URL -- its query is never interpreted (it may
        // itself contain a __proxy_target__ parameter). kind
        // "proxy": a request/response URL; only a same-origin
        // /proxy path has its target parameter unwrapped (nested
        // proxy URLs up to the server's depth of 4), a direct
        // cross-origin URL names its own origin. Anything else
        // (same-origin non-proxy, data:/blob:, opaque origin)
        // returns null: callers send nothing and ingest drops,
        // never falling back to the page bucket.
        targetOf: (url, kind) => {
            try {
                if (!url) return null;
                let u = new URL(url, window.location.href);
                if (kind === "raw") {
                    return /^https?:$/.test(u.protocol)
                        ? { origin: u.origin, pathname: u.pathname, viaProxy: true } : null;
                }
                let viaProxy = false;
                for (let depth = 0; depth < 4; depth++) {
                    if (u.origin !== window.location.origin)
                        return /^https?:$/.test(u.protocol)
                            ? { origin: u.origin, pathname: u.pathname, viaProxy } : null;
                    if (u.pathname !== CFG.PROXY_PATH &&
                        u.pathname.indexOf(CFG.PROXY_PATH + "/") !== 0) return null;
                    const t = u.searchParams.get(CFG.PARAM) ||
                        u.searchParams.get(CFG.PARAM_FALLBACK);
                    if (!t) return null;
                    viaProxy = true;
                    u = new URL(t, window.location.href);
                }
                return (u.origin !== window.location.origin && /^https?:$/.test(u.protocol))
                    ? { origin: u.origin, pathname: u.pathname, viaProxy: true } : null;
            } catch(e) { return null; }
        },
        pageTarget: () => {
            try {
                const u = new URL(currentTarget);
                return /^https?:$/.test(u.protocol)
                    ? { origin: u.origin, pathname: u.pathname, viaProxy: true } : null;
            } catch(e) { return null; }
        },
        // Pure read: never creates a bucket key (fetch targets are
        // unbounded; empty keys must not accumulate per origin).
        get: (origin) => {
            try {
                const raw = localStorage.getItem(CookieJar.key(origin));
                if (raw === null) return {};
                const map = JSON.parse(raw || "{}");
                return (map && typeof map === "object") ? map : {};
            } catch(e) { return {}; }
        },
        set: (origin, map) => {
            try {
                if (Object.keys(map).length)
                    localStorage.setItem(CookieJar.key(origin), JSON.stringify(map));
                else localStorage.removeItem(CookieJar.key(origin));
            } catch(e) {}
        },
        migratePage: () => {
            const page = CookieJar.pageTarget();
            if (!page) return;
            try {
                if (localStorage.getItem("cj3m_" + page.origin) !== null) return;
                const imported = {};
                const cj2 = localStorage.getItem("cj2_" + page.origin);
                if (cj2 !== null) {
                    const legacy = JSON.parse(cj2 || "{}");
                    for (const k in legacy) {
                        const i = k.indexOf(CookieJar.SEP);
                        if (i > 0 && k.charAt(i + 1) === "/") imported[k] = legacy[k];
                    }
                } else {
                    const legacy = JSON.parse(
                        localStorage.getItem("cj_" + page.origin) || "{}");
                    for (const k in legacy)
                        imported[encodeURIComponent(k) + CookieJar.SEP + "/"] = legacy[k];
                }
                const map = CookieJar.get(page.origin);
                for (const k in imported)
                    if (!(k in map)) map[k] = imported[k];
                CookieJar.set(page.origin, map);
                localStorage.setItem("cj3m_" + page.origin, "1");
            } catch(e) {}
        },
        cookiePath: (c, reqPath) => {
            const semi = c.indexOf(";");
            const attrs = semi >= 0 ? c.slice(semi + 1) : "";
            const pms = [...attrs.matchAll(/(?:^|;)\\s*path\\s*=\\s*([^;]*)/gi)];
            let p = pms.length ? pms[pms.length - 1][1].trim().replace(/^"(.*)"$/, "$1") : "";
            if (p.charAt(0) !== "/") {
                const rp = reqPath || "/";
                const last = rp.lastIndexOf("/");
                p = last <= 0 ? "/" : rp.slice(0, last);
            }
            return p;
        },
        ingest: (list, target) => {
            if (!Array.isArray(list) || !list.length || !target) return;
            const map = CookieJar.get(target.origin);
            list.forEach(c => {
                const [pair] = c.split(";");
                const [k, ...v] = pair.split("=");
                if (!k || !k.trim()) return;
                const key = encodeURIComponent(k.trim()) + CookieJar.SEP +
                    CookieJar.cookiePath(c, target.pathname);
                // Deletion cookies must delete (q-bunproxy-promo-0078),
                // and only their own (name, Path) entry (q-0082).
                const semi = c.indexOf(";");
                const attrs = semi >= 0 ? c.slice(semi + 1) : "";
                const ma = attrs.match(/(?:^|;)\\s*max-age\\s*=\\s*(-?\\d+)/i);
                const ex = attrs.match(/(?:^|;)\\s*expires\\s*=\\s*([^;]+)/i);
                if (ma ? Number(ma[1]) <= 0 : (ex && Date.parse(ex[1]) <= Date.now()))
                    delete map[key];
                else map[key] = v.join("=").trim();
            });
            CookieJar.set(target.origin, map);
        },
        toHeader: (target) => {
            if (!target) return "";
            const rp = target.pathname || "/";
            const map = CookieJar.get(target.origin);
            const best = {};
            for (const k in map) {
                const i = k.indexOf(CookieJar.SEP);
                if (i < 0) continue;
                let name = k.slice(0, i);
                try { name = decodeURIComponent(name); } catch(e) {}
                const cp = k.slice(i + 1);
                const match = cp === rp ||
                    (rp.indexOf(cp) === 0 && (cp.charAt(cp.length - 1) === "/" || rp.charAt(cp.length) === "/"));
                if (!match) continue;
                if (!best[name] || cp.length > best[name].len)
                    best[name] = { len: cp.length, value: map[k] };
            }
            return Object.entries(best)
                .sort((a, b) => b[1].len - a[1].len)
                .map(([k, e]) => k + "=" + e.value).join("; ");
        }
    };
    CookieJar.migratePage();
    // Initial Ingest: the document's own target origin is the one
    // place the page target is the correct attribution.
    if (window.__INITIAL_COOKIES__)
        CookieJar.ingest(window.__INITIAL_COOKIES__, CookieJar.pageTarget());

    // --- URL Rewriter ---
    // Client-side asset-dir memory: the server bp_base cookie is not
    // reliable (edge cache hits strip Set-Cookie; measured Squoosh
    // q-0037, cookie absent on repeat loads). Remember the directory
    // of asset URLs proxify itself resolves, in sessionStorage.
    let lastAssetDir = "";
    try { lastAssetDir = sessionStorage.getItem("bp_asset_dir") || ""; } catch(e) {}
    const SKIP_RE = /^\\s*(?:#|javascript:|data:|blob:|about:|mailto:|tel:|sms:|view-source:|chrome(?:-extension)?:)/i;
    // Mirror of server wrap()'s bpv stamp (q-bunproxy-promo-0047):
    // dynamically loaded JS/CSS must carry the same rewrite version
    // as server-rewritten tags, or it falls to no-cache (fresh, just
    // uncached) instead of the versioned immutable path.
    function bpvSuffix(absolute) {
        try {
            const p = new URL(absolute).pathname;
            return (/\\.(js|mjs|css)$/i.test(p) || /\\/_\\/(js|ss)\\//.test(p)) ? "&bpv=" + CFG.BPV : "";
        } catch(e) { return ""; }
    }
    function proxify(input) {
        if (input == null || !currentTarget) return input;
        const url = String(input).trim().replace(/^["']+/, "").replace(/["']+$/, "");
        if (!url || SKIP_RE.test(url)) return input;
        if (url.includes(CFG.PROXY_PATH + "?" + CFG.PARAM)) return input;
        try { if (new URL(url, window.location.href).pathname.startsWith(CFG.PROXY_PATH + "/")) return input; } catch(e) {}
        // The proxy's own script is same-origin but not a target-origin
        // path. Exempting it only from the remap below still let the
        // generic absolute-URL wrap turn fetch(scriptSrc) into
        // /proxy?__proxy_target__=<own origin>/s_override.js, and the
        // Worker fetching its own zone answered 522 (measured q-0040
        // probe40, 9/9 loads). Other same-origin paths keep the remap
        // (YouTube /youtubei built from location.origin, asset chunks).
        try {
            const selfU = new URL(url, window.location.href);
            if (selfU.origin === window.location.origin && selfU.pathname === "/s_override.js") return input;
            // The proxy zone's own tag-gateway paths (mirror of worker
            // bpIsGatewayPath, q-bunproxy-promo-0105): the operator's
            // GA tag injected into proxied pages collects same-origin
            // relative (/<seg>/ga/g/c); remapping it onto the target
            // origin 404d on the target and leaked the tid there.
            // Bare same-origin form only -- an absolute target-origin
            // gateway URL still wraps below.
            if (selfU.origin === window.location.origin &&
                /^\\/[^/]+\\/(ga\\/g\\/c|gtag\\/js)$/.test(selfU.pathname)) return input;
        } catch(e) {}
        try {
            const base = new URL(currentTarget);
            let absolute;
            // Sites build API URLs from window.location.origin, which on
            // a proxied page is the proxy origin (YouTube player POSTs
            // /youtubei/v1/player that way, measured 2026-12-10). A
            // same-origin absolute URL outside /proxy is really a
            // target-origin path; remap it before wrapping.
            try {
                const self = new URL(url, window.location.href);
                if (self.origin === window.location.origin && !self.pathname.startsWith(CFG.PROXY_PATH) && self.pathname !== "/s_override.js") {
                    // Asset chunks (module.css/js) live next to the bundles
                    // that load them, often on a CDN origin, not the page
                    // origin; bp_base cookie carries that directory. Only root-level
                    // (single-segment) paths had their directory dropped; a path
                    // already carrying its directory (/c/Compress-*.js, Squoosh
                    // AMD loader preload->script double proxify, q-0037) must
                    // resolve on the target origin as-is, not under bp_base again.
                    const bom = document.cookie.match(new RegExp("(?:^|;\\\\s*)bp_b_" + bpPathHash(base.origin) + "=([^;]+)"));
                    const bm = document.cookie.match(/(?:^|;\\s*)bp_base=([^;]+)/);
                    let assetDir = (bom ? decodeURIComponent(bom[1].replace(/^\\d{10,}\\./, "")) : "") || lastAssetDir || (bm ? decodeURIComponent(bm[1]) : "");
                    // Page-dir chunk (q-bunproxy-promo-0060): a webpack
                    // chunk resolved relative to the virtual page path
                    // lands in the page's own directory
                    // (/souta-lab/<chunk>-<hash>.js for the repo page
                    // /souta-lab/bunproxy), but its real home is the
                    // bundle dir. The hashed-basename guard keeps
                    // genuine page-dir assets (main.js) untouched.
                    const pageDir = base.pathname.slice(0, base.pathname.lastIndexOf("/") + 1);
                    const selfDir = self.pathname.slice(0, self.pathname.lastIndexOf("/") + 1);
                    const selfBase = self.pathname.slice(self.pathname.lastIndexOf("/") + 1);
                    const pageDirChunk = pageDir !== "/" && selfDir === pageDir &&
                        /[-.][0-9a-f]{8,}[.]/i.test(selfBase) &&
                        /[.](css|js|mjs|wasm|json|map)$/i.test(self.pathname);
                    if (!assetDir && (/^\\/[^\\/]+\\.[a-z0-9]+$/i.test(self.pathname) || pageDirChunk)) {
                        // Learn the bundle directory from server-rewritten
                        // script/link tags already in the DOM: their
                        // __proxy_target__ values name the real asset dir
                        // (github.githubassets.com/assets/), which neither
                        // lastAssetDir (server-rewritten URLs early-return
                        // above) nor a stripped bp_base cookie supplied
                        // (q-bunproxy-promo-0042). Most frequent dir wins.
                        try {
                            const counts = {};
                            const els = document.querySelectorAll("script[src], link[href]");
                            for (let i = 0; i < els.length; i++) {
                                const v = els[i].getAttribute("src") || els[i].getAttribute("href") || "";
                                const ti = v.indexOf(CFG.PARAM + "=");
                                if (ti < 0) continue;
                                let t = decodeURIComponent(v.slice(ti + CFG.PARAM.length + 1).split("&")[0]);
                                if (!/\\.(js|css|mjs)(\\?|$)/.test(t)) continue;
                                const dir = new URL(".", t).href;
                                const dp = new URL(dir).pathname;
                                // Tag/analytics/chat dirs never own lazy
                                // chunks (mirror of worker bpIsTagHost,
                                // q-bunproxy-promo-0105): injected gtm/
                                // liveperson scripts winning this vote
                                // re-rooted united.com root chunks there.
                                if (dp === "/" || /\\.(js|css|mjs)\\//.test(dp) ||
                                    /(^|\\.)(googletagmanager\\.com|google-analytics\\.com|googlesyndication\\.com|doubleclick\\.net|liveperson\\.net|lpsnmedia\\.net|facebook\\.net|hotjar\\.com)$/.test(new URL(dir).hostname)) continue;
                                counts[dir] = (counts[dir] || 0) + 1;
                            }
                            let best = "", bestN = 0;
                            for (const d in counts) if (counts[d] > bestN) { best = d; bestN = counts[d]; }
                            if (best) {
                                assetDir = best;
                                lastAssetDir = best;
                                try { sessionStorage.setItem("bp_asset_dir", best); } catch(e) {}
                                try { document.cookie = "bp_b_" + bpPathHash(base.origin) + "=" + Date.now() + "." + encodeURIComponent(best) + "; Path=/; SameSite=Lax"; } catch(e) {}
                            }
                        } catch(e) {}
                    }
                    // No lastAssetDir learning here (q-bunproxy-promo-0060):
                    // this self-origin path is a guess remapped onto the
                    // page origin, and learning its directory poisoned
                    // later root-asset resolution (github.com/souta-lab/
                    // learned from a mis-resolved chunk). Verified asset
                    // dirs come from the DOM learn above, bp_b, and
                    // absolute-URL proxify below.
                    // Suffix-dir recovery (q-bunproxy-promo-0051): a module
                    // resolving ../build/pdf.worker.mjs against its /proxy
                    // import.meta.url collapses to proxy-origin
                    // /build/pdf.worker.mjs, losing the /pdf.js prefix
                    // (pdf.js viewer: worker 404, pages 0). DOM script/link
                    // targets name the real dirs on the page origin; if one
                    // ends with the requested first segment (/pdf.js/build/
                    // for /build/...), re-root under it. Same-origin dirs
                    // only, so CDN asset dirs (githubassets) never hijack.
                    let suffixAbs = "";
                    try {
                        const segs = self.pathname.split("/");
                        if (segs.length > 2 && /\\.[a-z0-9]+$/i.test(segs[segs.length - 1])) {
                            const first = "/" + segs[1] + "/";
                            let bestDir = "";
                            const els = document.querySelectorAll("script[src], link[href]");
                            for (let i = 0; i < els.length; i++) {
                                const v = els[i].getAttribute("src") || els[i].getAttribute("href") || "";
                                const ti = v.indexOf(CFG.PARAM + "=");
                                if (ti < 0) continue;
                                let t = decodeURIComponent(v.slice(ti + CFG.PARAM.length + 1).split("&")[0]);
                                const du = new URL(".", t);
                                if (du.origin !== base.origin) continue;
                                if (du.pathname !== first && du.pathname.endsWith(first) && du.pathname.length > bestDir.length) bestDir = du.pathname;
                            }
                            if (bestDir) suffixAbs = base.origin + bestDir + self.pathname.slice(first.length) + self.search + self.hash;
                        }
                    } catch(e) {}
                    if (suffixAbs) absolute = suffixAbs;
                    else if (pageDirChunk && assetDir) {
                        try { absolute = new URL(selfBase, assetDir).href + self.search + self.hash; }
                        catch(e) { absolute = base.origin + self.pathname + self.search + self.hash; }
                    }
                    else if (assetDir && (/^\\/[^\\/]+\.(css|js|mjs|wasm|json|map|zip|bin|data)$/.test(self.pathname) ||
                        (/^\\/[^\\/]+\\.(webp|png|jpe?g|gif|svg|avif|ico|woff2?|ttf|otf|mp4|webm|mp3|wav|glb|gltf)$/i.test(self.pathname)))) {
                        try { absolute = new URL("." + self.pathname, assetDir).href + self.search + self.hash; }
                        catch(e) { absolute = base.origin + self.pathname + self.search + self.hash; }
                    } else absolute = base.origin + self.pathname + self.search + self.hash;
                    return CFG.PROXY_PATH + "?" + CFG.PARAM + "=" + encodeURIComponent(absolute) + bpvSuffix(absolute);
                }
            } catch(e) {}
            const m = url.match(/^([a-z][a-z0-9+.-]*):/i);
            if (m) { if (!/^https?$/i.test(m[1])) return input; absolute = url; }
            else if (url.startsWith("//")) absolute = base.protocol + url;
            else absolute = new URL(url, base).href;
            // Mirror server UrlManager.wrap: Closure loader URLs must keep
            // their /_/js/ or /_/ss/ path or the loader rejects its own URL.
            const u = new URL(absolute);
            if (/\\/_\\/(js|ss)\\//.test(u.pathname))
                return CFG.PROXY_PATH + u.pathname + "?" + CFG.PARAM + "=" + encodeURIComponent(absolute) + bpvSuffix(absolute);
            return CFG.PROXY_PATH + "?" + CFG.PARAM + "=" + encodeURIComponent(absolute) + bpvSuffix(absolute);
        } catch { return input; }
    }
    function proxifySrcset(value) {
        if (!value) return value;
        // Parse candidates without splitting inside data: URLs: a
        // naive split(",") turned Squoosh's feature-test
        // srcset="data:,x" into "data:, /proxy?.../x", the browser
        // fetched the bare "data:" candidate (ERR_INVALID_URL,
        // measured 2026-12-11 q-bunproxy-promo-0053) and the
        // avif/webp support probe read the wrong candidate. A
        // candidate URL is one whitespace-free token (data URIs
        // included, commas and all), optionally followed by a
        // w/h/x descriptor and a comma separator.
        const out = [];
        let rest = String(value).trim();
        while (rest) {
            const m = rest.match(/^([^\\s]+)(?:\\s+(\\d+w|\\d+h|[\\d.]+x))?\\s*(?:,|$)/);
            if (!m) return value;
            let url = m[1];
            if (!m[2] && url.endsWith(",") && !/^data:/i.test(url))
                url = url.slice(0, -1);
            out.push((SKIP_RE.test(url) ? url : proxify(url)) + (m[2] ? " " + m[2] : ""));
            rest = rest.slice(m[0].length).trim();
        }
        return out.join(", ");
    }

    // --- Interceptors ---
    // 1. Fetch
    const origFetch = window.fetch;
    window.fetch = async function(input, init = {}) {
        let url = input instanceof Request ? input.url : input;
        url = proxify(url);
        const headers = new Headers(init.headers || (input instanceof Request ? input.headers : {}));
        // Send-time snapshot (q-bunproxy-promo-0084): the bucket is
        // the request's effective target origin, fixed now so a
        // later SPA navigation cannot re-attribute the response.
        // Only proxied requests carry the jar header; a direct
        // cross-origin fetch gains nothing from X-Proxy-Cookie
        // (only the Worker translates it) and would trip CORS.
        const jarTarget = CookieJar.targetOf(url, "proxy");
        const cookies = (jarTarget && jarTarget.viaProxy)
            ? CookieJar.toHeader(jarTarget) : "";
        if (cookies) headers.set(CFG.COOKIE_KEY_REQ, cookies);
        let reqInput = url;
        let newInit = { ...init, headers };
        if (input instanceof Request) {
            // Preserve method/body/mode of a Request object; passing only
            // the URL would silently downgrade POSTs to GET.
            try { reqInput = new Request(url, input); newInit = { ...init, headers }; }
            catch(e) { if (input.body && !newInit.body) { newInit.body = input.body; newInit.duplex = "half"; } if (!newInit.method) newInit.method = input.method; }
        }
        let res = await origFetch(reqInput, newInit);
        // Collapsed-path 404 recovery (q-bunproxy-promo-0051): code that
        // resolves a relative file against window.location (the /proxy
        // URL) loses its directory -- pdf.js fetched /ja/viewer.ftl and
        // /compressed.tracemonkey-pldi-09.pdf at the origin root. On a
        // GET 404 for a file-like proxied target, retry under each
        // same-origin directory the DOM already names (script/link
        // targets: /pdf.js/web/, /pdf.js/web/locale/, ...) and the page
        // directory, first non-404 wins.
        try {
            const method = (init.method || (input instanceof Request ? input.method : "GET") || "GET").toUpperCase();
            if (res.status === 404 && method === "GET" && currentTarget && typeof url === "string") {
                const tu = new URL(url, window.location.href);
                const target = tu.searchParams.get(CFG.PARAM);
                if (target) {
                    const t = new URL(target);
                    const base = new URL(currentTarget);
                    if (t.origin === base.origin && /\\.[a-z0-9]+$/i.test(t.pathname)) {
                        const dirs = [];
                        const addDir = (d) => { if (d && !dirs.includes(d)) dirs.push(d); };
                        addDir(new URL(".", base.href).pathname);
                        const els = document.querySelectorAll("script[src], link[href]");
                        for (let i = 0; i < els.length; i++) {
                            const v = els[i].getAttribute("src") || els[i].getAttribute("href") || "";
                            const ti = v.indexOf(CFG.PARAM + "=");
                            if (ti < 0) continue;
                            try {
                                const du = new URL(".", decodeURIComponent(v.slice(ti + CFG.PARAM.length + 1).split("&")[0]));
                                if (du.origin === base.origin) addDir(du.pathname);
                            } catch(e) {}
                        }
                        for (const d of dirs.slice(0, 6)) {
                            const candPath = d + t.pathname.replace(/^\\//, "");
                            if (candPath === t.pathname) continue;
                            const cand = proxify(base.origin + candPath + t.search);
                            const candHeaders = new Headers(headers);
                            const candCookies = CookieJar.toHeader(
                                CookieJar.targetOf(cand, "proxy"));
                            if (candCookies) candHeaders.set(CFG.COOKIE_KEY_REQ, candCookies);
                            else candHeaders.delete(CFG.COOKIE_KEY_REQ);
                            const r2 = await origFetch(cand,
                                { ...newInit, method: "GET", headers: candHeaders });
                            if (r2.status !== 404) { res = r2; break; }
                        }
                    }
                }
            }
        } catch(e) {}
        
        // Response Cookies
        const setCookies = res.headers.get(CFG.COOKIE_KEY_RES);
        if (setCookies) CookieJar.ingest(JSON.parse(setCookies),
            CookieJar.targetOf(res.headers.get(CFG.TARGET_KEY_RES), "raw") ||
            jarTarget || CookieJar.targetOf(res.url, "proxy"));
        
        return res;
    };

    // 2. XHR
    const origXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url, ...args) {
        this.__bpProxyUrl = proxify(url);
        return origXhrOpen.call(this, method, this.__bpProxyUrl, ...args);
    };
    const origXhrSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function(body) {
        this.__bpJarTarget = CookieJar.targetOf(this.__bpProxyUrl, "proxy");
        const cookies = (this.__bpJarTarget && this.__bpJarTarget.viaProxy)
            ? CookieJar.toHeader(this.__bpJarTarget) : "";
        if (cookies) this.setRequestHeader(CFG.COOKIE_KEY_REQ, cookies);
        
        if (!this.__bpJarListener) { this.__bpJarListener = true;
        this.addEventListener("readystatechange", () => {
            if (this.readyState === 4) {
                const h = this.getResponseHeader(CFG.COOKIE_KEY_RES);
                if (h) CookieJar.ingest(JSON.parse(h),
                    CookieJar.targetOf(this.getResponseHeader(CFG.TARGET_KEY_RES), "raw") ||
                    this.__bpJarTarget ||
                    CookieJar.targetOf(this.responseURL, "proxy"));
            }
        }); }
        return origXhrSend.call(this, body);
    };

    // Dynamic import routing (q-bunproxy-promo-0054): rewritten JS and
    // inline scripts call __bpDynImport instead of import( so expression
    // specifiers (import(indexURL + "pyodide.mjs")) proxify at runtime.
    // Bare specifiers pass through for importmap resolution.
    window.__bpDynImport = function(u, o) {
        const s = String(u);
        // Learn the module directory as assetDir (q-bunproxy-promo-0054):
        // Pyodide derives indexURL from the stack-trace fileName, which
        // on the proxy origin collapses to the proxy root, so its
        // python_stdlib.zip fetch lands on /python_stdlib.zip. With the
        // imported module's real directory recorded, the root-file
        // assetDir remap in proxify re-roots it under the CDN dir.
        try {
            if (/^https?:\\/\\//i.test(s) && new URL(s).origin !== window.location.origin) {
                lastAssetDir = new URL(".", s).href;
                sessionStorage.setItem("bp_asset_dir", lastAssetDir);
            }
        } catch(e) {}
        const t = (/^(https?:)?\\/\\//i.test(s) || s.charAt(0) === "/" ||
            s.indexOf("./") === 0 || s.indexOf("../") === 0) ? proxify(s) : s;
        return o !== undefined ? import(t, o) : import(t);
    };
    // 3. sendBeacon (YouTube QoE stats ping: POST type=Ping, measured
    // 2026-12-10 q-bunproxy-promo-0026; fetch/XHR hooks never see it)
    if (navigator.sendBeacon) {
        const origBeacon = navigator.sendBeacon.bind(navigator);
        navigator.sendBeacon = function(url, data) { return origBeacon(proxify(url), data); };
    }
    // 4. EventSource / Worker script URLs (worker internals remain a
    // separate realm; at least the worker script itself goes via proxy)
    if (window.EventSource) {
        const OrigES = window.EventSource;
        window.EventSource = function(url, init) { return new OrigES(proxify(url), init); };
        window.EventSource.prototype = OrigES.prototype;
    }
    // Blob workers (q-bunproxy-promo-0051, narrowed q-bunproxy-promo-0054):
    // tesseract.js/monaco build a blob shim that importScripts() an
    // absolute CDN worker URL; the inherited page CSP blocked it and OCR
    // never started (measured). q-0051 prepended the worker bootstrap to
    // every JS/importScripts string blob at construction, which also
    // rewrote JS *download* blobs (measured q-0054: a 55-byte userscript
    // blob became 3182 bytes with the bootstrap first, so the
    // ==UserScript== header was no longer at the top). Instead record
    // JS-blob parts at construction, track blob: URLs through
    // createObjectURL, and swap in a prelude copy only when such a URL
    // reaches a Worker/SharedWorker ctor. Download/fetch reads of the
    // original blob stay byte-identical. A blob whose URL is minted in
    // another realm is untracked and passes through unpreluded.
    const OrigBlob = window.Blob;
    const bpBlobParts = new WeakMap();
    const bpBlobUrls = new Map();
    const origCreateObjectURL = URL.createObjectURL.bind(URL);
    const origRevokeObjectURL = URL.revokeObjectURL.bind(URL);
    if (OrigBlob) {
        window.Blob = function(parts, opts) {
            const blob = new OrigBlob(parts, opts);
            try {
                const type = (opts && opts.type) || "";
                if (currentTarget && Array.isArray(parts) && parts.length &&
                    parts.every((x) => typeof x === "string")) {
                    const joined = parts.join("");
                    if (/javascript|ecmascript/i.test(type) || /importScripts\\s*\\(/.test(joined)) {
                        bpBlobParts.set(blob, { parts: parts.slice(), opts: opts });
                    }
                }
            } catch(e) {}
            return blob;
        };
        window.Blob.prototype = OrigBlob.prototype;
        URL.createObjectURL = function(obj) {
            const u = origCreateObjectURL(obj);
            try {
                const rec = bpBlobParts.get(obj);
                if (rec) bpBlobUrls.set(u, rec);
            } catch(e) {}
            return u;
        };
        URL.revokeObjectURL = function(u) {
            bpBlobUrls.delete(String(u));
            return origRevokeObjectURL(u);
        };
    }
    function bpWorkerUrl(url) {
        try {
            const rec = bpBlobUrls.get(String(url));
            if (rec && currentTarget) {
                const pre = "globalThis.__bpBaseOverride=" + JSON.stringify(currentTarget) + ";" +
                    BP_BOOT.replace("__BPV__", CFG.BPV);
                return origCreateObjectURL(new OrigBlob([pre].concat(rec.parts), rec.opts));
            }
        } catch(e) {}
        const p = proxify(url);
        try {
            if (currentTarget && typeof p === "string" && p.indexOf("/proxy") >= 0 &&
                p.indexOf("__bp_page_origin=") < 0)
                return p + (p.indexOf("?") >= 0 ? "&" : "?") +
                    "__bp_page_origin=" + encodeURIComponent(new URL(currentTarget).origin);
        } catch(e) {}
        return p;
    }
    if (window.FontFace) {
        const OrigFontFace = window.FontFace;
        window.FontFace = function(family, source, descriptors) {
            try {
                if (typeof source === "string" && source.indexOf("url(") >= 0) {
                    source = source.replace(/url\\(\\s*(['"]?)([^'")]+)\\1\\s*\\)/g, function(m, q, u) {
                        return "url(" + proxify(u.trim()) + ")";
                    });
                }
            } catch(e) {}
            return new OrigFontFace(family, source, descriptors);
        };
        window.FontFace.prototype = OrigFontFace.prototype;
    }
    // BroadcastChannel names are origin-scoped, and every proxied site
    // shares the proxy origin: a channel named e.g. "pp-tabs" receives
    // posts from any other proxied tab/site using the same name
    // (Photopea's tab-recovery channel threw reading 'id' of an
    // undefined registry entry, q-bunproxy-promo-0057/0059). Suffix
    // the target origin so same-site tabs still meet (both sides get
    // the same suffix) and other sites cannot. Worker realm gets the
    // same suffix in workerBootScript.
    if (window.BroadcastChannel && currentTarget) {
        try {
            const OrigBC = window.BroadcastChannel;
            const bcSuffix = "@" + new URL(currentTarget).origin;
            window.BroadcastChannel = function(name) {
                return new OrigBC(String(name) + bcSuffix);
            };
            window.BroadcastChannel.prototype = OrigBC.prototype;
        } catch(e) {}
    }
    if (window.Worker) {
        const OrigWorker = window.Worker;
        window.Worker = function(url, opts) { return new OrigWorker(bpWorkerUrl(url), opts); };
        window.Worker.prototype = OrigWorker.prototype;
    }
    // SharedWorker was not wrapped (q-bunproxy-promo-0051): an absolute
    // script URL threw a cross-origin ctor error, a relative one would
    // resolve on the proxy origin. Same proxify as Worker; the realm
    // then carries __proxy_target__ and the worker bootstrap governs it.
    if (window.SharedWorker) {
        const OrigSharedWorker = window.SharedWorker;
        window.SharedWorker = function(url, opts) { return new OrigSharedWorker(bpWorkerUrl(url), opts); };
        window.SharedWorker.prototype = OrigSharedWorker.prototype;
    }
    // 4b. WebSocket: rewrite ws(s)://host/path to this origin's /proxy
    // with an https target; the Worker forwards the upgrade upstream.
    // Without this, connect-src would need a ws:/wss: scheme allowance,
    // which permits direct WebSockets to any host (q-bunproxy-promo-0032).
    if (window.WebSocket) {
        const OrigWS = window.WebSocket;
        const WS = function(url, protocols) {
            let u = String(url);
            try {
                const abs = new URL(u, currentTarget || window.location.href);
                if (/^wss?:$/.test(abs.protocol) && abs.host !== window.location.host) {
                    const http = (abs.protocol === "wss:" ? "https:" : "http:") + "//" + abs.host + abs.pathname + abs.search;
                    u = (window.location.protocol === "https:" ? "wss://" : "ws://") + window.location.host + CFG.PROXY_PATH + "?" + CFG.PARAM + "=" + encodeURIComponent(http);
                }
            } catch(e) {}
            return protocols !== undefined ? new OrigWS(u, protocols) : new OrigWS(u);
        };
        WS.prototype = OrigWS.prototype;
        WS.CONNECTING = 0; WS.OPEN = 1; WS.CLOSING = 2; WS.CLOSED = 3;
        window.WebSocket = WS;
    }
    // 5. window.open navigation stays in the proxy
    const origOpen = window.open;
    window.open = function(url, ...rest) { return origOpen.call(window, url ? proxify(url) : url, ...rest); };

    // 6. Element property setters + setAttribute: script/img elements
    // created detached (document.createElement + el.src = absolute) start
    // fetching on insertion, before the async MutationObserver can run
    // (doubleclick ad_status.js + google.com/js/th, measured 2026-12-10).
    // Hooking the setters rewrites synchronously at assignment time.
    const URL_ATTRS = { src: 1, href: 1, action: 1, data: 1, poster: 1, formaction: 1 };
    function hookProp(proto, prop, isSrcset) {
        if (!proto) return;
        const desc = Object.getOwnPropertyDescriptor(proto, prop);
        if (!desc || !desc.set || !desc.configurable) return;
        Object.defineProperty(proto, prop, {
            configurable: true, enumerable: desc.enumerable,
            get: desc.get,
            set: function(v) {
                // Remember the pre-proxify URL: AMD loaders (Squoosh)
                // key modules by requested URL but register under
                // document.currentScript.src, which proxify rewrites
                // to /proxy?... and the keys never match (q-0037).
                if (prop === "src" && this.tagName === "SCRIPT") {
                    try { this.dataset.bpOrigSrc = new URL(v, window.location.href).href; } catch(e) {}
                }
                desc.set.call(this, isSrcset ? proxifySrcset(v) : proxify(v));
            }
        });
    }
    try {
        hookProp(window.HTMLScriptElement && HTMLScriptElement.prototype, "src");
        hookProp(window.HTMLImageElement && HTMLImageElement.prototype, "src");
        hookProp(window.HTMLImageElement && HTMLImageElement.prototype, "srcset", true);
        hookProp(window.HTMLIFrameElement && HTMLIFrameElement.prototype, "src");
        hookProp(window.HTMLLinkElement && HTMLLinkElement.prototype, "href");
        hookProp(window.HTMLMediaElement && HTMLMediaElement.prototype, "src");
        hookProp(window.HTMLSourceElement && HTMLSourceElement.prototype, "src");
        hookProp(window.HTMLSourceElement && HTMLSourceElement.prototype, "srcset", true);
        hookProp(window.HTMLEmbedElement && HTMLEmbedElement.prototype, "src");
        hookProp(window.HTMLTrackElement && HTMLTrackElement.prototype, "src");
        hookProp(window.HTMLInputElement && HTMLInputElement.prototype, "src");
        hookProp(window.HTMLFormElement && HTMLFormElement.prototype, "action");
        hookProp(window.HTMLObjectElement && HTMLObjectElement.prototype, "data");
        hookProp(window.HTMLVideoElement && HTMLVideoElement.prototype, "poster");
    } catch(e) {}
    const origSetAttribute = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function(name, value) {
        const n = String(name).toLowerCase();
        if (n === "src" && this.tagName === "SCRIPT") {
            try { this.dataset.bpOrigSrc = new URL(value, window.location.href).href; } catch(e) {}
        }
        if (URL_ATTRS[n]) value = proxify(value);
        else if (n === "srcset") value = proxifySrcset(value);
        const r = origSetAttribute.call(this, name, value);
        if (this.tagName === "LINK" && (n === "rel" || n === "crossorigin") &&
            /(^|\s)(module)?preload(\s|$)/.test(this.rel || "") &&
            (this.hasAttribute("crossorigin") || /(^|\s)modulepreload(\s|$)/.test(this.rel || "") || this.as === "font"))
            origSetAttribute.call(this, "crossorigin", "anonymous");
        return r;
    };
    // document.currentScript.src must report the pre-proxify URL (see
    // bpOrigSrc above) or AMD module registration keys mismatch.
    try {
        const csDesc = Object.getOwnPropertyDescriptor(Document.prototype, "currentScript");
        if (csDesc && csDesc.get && csDesc.configurable) {
            Object.defineProperty(document, "currentScript", {
                configurable: true,
                get: function() {
                    const el = csDesc.get.call(document);
                    if (!el || !el.dataset || !el.dataset.bpOrigSrc) return el;
                    return new Proxy(el, { get: function(t, p) {
                        if (p === "src") return t.dataset.bpOrigSrc;
                        const v = t[p];
                        return typeof v === "function" ? v.bind(t) : v;
                    }});
                }
            });
        }
    } catch(e) {}
    // 7. innerHTML/outerHTML/insertAdjacentHTML: fragment parsing starts
    // fetching nested img/script URLs before MutationObserver runs
    // (measured 2026-12-10 selftest: direct fetch, then proxified refetch).
    // Rewrite URL attributes in the HTML string before it is parsed.
    function rewriteHtmlUrls(html) {
        return String(html).replace(/(\\s(?:src|href|action|poster|data|formaction)\\s*=\\s*)(["'])([^"']*)\\2/gi,
            (m, pre, q, u) => pre + q + proxify(u) + q)
          .replace(/(\\ssrcset\\s*=\\s*)(["'])([^"']*)\\2/gi,
            (m, pre, q, u) => pre + q + proxifySrcset(u) + q);
    }
    try {
        for (const prop of ["innerHTML", "outerHTML"]) {
            const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
            if (desc && desc.set && desc.configurable) Object.defineProperty(Element.prototype, prop, {
                configurable: true, enumerable: desc.enumerable, get: desc.get,
                set: function(v) { desc.set.call(this, rewriteHtmlUrls(v)); }
            });
        }
        const origInsertAdjacent = Element.prototype.insertAdjacentHTML;
        Element.prototype.insertAdjacentHTML = function(pos, html) { return origInsertAdjacent.call(this, pos, rewriteHtmlUrls(html)); };
    } catch(e) {}

    // --- DOM Observer (Auto-Rewrite) ---
    const ATTRS = ["src", "href", "action", "data", "poster", "formaction"];
    function processNode(node) {
        if (node.nodeType !== 1) return;
        // innerHTML/fragment insertions report only the top node; walk
        // descendants or nested script/img URLs leak untouched.
        processElement(node);
        if (node.querySelectorAll) node.querySelectorAll("[src],[href],[action],[data],[poster],[srcset],[style]").forEach(processElement);
    }
    function processElement(node) {
        if (node.hasAttribute("integrity")) node.removeAttribute("integrity");
        // Mirror the server preload rule (q-bunproxy-promo-0049):
        // preload/modulepreload links keep crossorigin="anonymous" so
        // their credentials mode matches the script/module/font fetch.
        if (node.tagName === "LINK" && /(^|\s)(module)?preload(\s|$)/.test(node.rel || "") &&
            (node.hasAttribute("crossorigin") || /(^|\s)modulepreload(\s|$)/.test(node.rel || "") || node.as === "font"))
            origSetAttribute.call(node, "crossorigin", "anonymous");
        else if (node.hasAttribute("crossorigin")) node.removeAttribute("crossorigin");
        ATTRS.forEach(a => {
            if (node.hasAttribute(a)) {
                const val = node.getAttribute(a);
                const p = proxify(val);
                if (val !== p) origSetAttribute.call(node, a, p);
            }
        });
        if (node.hasAttribute("srcset")) {
            const val = node.getAttribute("srcset");
            const p = proxifySrcset(val);
            if (val !== p) origSetAttribute.call(node, "srcset", p);
        }
        if (node.tagName === "STYLE" && node.textContent && node.textContent.includes("url(")) {
             const val = node.textContent;
             const p = rewriteCssUrls(val);
             if (p !== val) node.textContent = p;
        }
        if (node.hasAttribute("style")) {
             const val = node.getAttribute("style");
             if (val.includes("url(")) {
                 const p = val.replace(/url\\(['"]?(.+?)['"]?\\)/g, (_, u) => "url('"+proxify(u.replace(/\\\\(.)/g, "$1"))+"')");
                 // Only write on change: an unconditional setAttribute
                 // re-triggers this observer forever and starves the main
                 // thread (watch page hang, measured 2026-12-10).
                 if (p !== val) origSetAttribute.call(node, "style", p);
             }
        }
    }
    
    function rewriteCssUrls(css) {
        // CSS-escape form (vscode.dev icon theme sets style textContent
        // with url('https\:\\/\\/main\\.vscode-cdn\\.net\\/...seti\\.woff'),
        // q-bunproxy-promo-0059): the browser unescapes that to the CDN
        // URL, but proxify saw a backslash-mangled relative path and
        // resolved it against the page origin, producing a nonsense
        // target; the site then re-set the escaped text and the font
        // went direct into a CORS wall. Unescape before proxifying.
        return String(css).replace(/url\\(\\s*['"]?([^'")\\s]+)['"]?\\s*\\)/g,
            (_, u) => "url('" + proxify(u.replace(/\\\\(.)/g, "$1")) + "')");
    }
    try {
        const proto = window.CSSStyleSheet && CSSStyleSheet.prototype;
        if (proto) {
            const origInsert = proto.insertRule;
            proto.insertRule = function(rule, index) {
                return origInsert.call(this, rewriteCssUrls(rule), index);
            };
            if (proto.replaceSync) {
                const origRS = proto.replaceSync;
                proto.replaceSync = function(text) { return origRS.call(this, rewriteCssUrls(text)); };
            }
            if (proto.replace) {
                const origR = proto.replace;
                proto.replace = function(text) { return origR.call(this, rewriteCssUrls(text)); };
            }
        }
    } catch(e) {}

    new MutationObserver(ms => {
        ms.forEach(m => {
            if (m.type === "attributes") processNode(m.target);
            else if (m.type === "characterData") {
                // style.textContent = css on an existing element (vscode
                // icon theme re-set, q-0059) surfaces only here and as a
                // text-node childList change below; processNode alone
                // returns early on nodeType !== 1.
                const p = m.target.parentElement;
                if (p && p.tagName === "STYLE") processNode(p);
            }
            else m.addedNodes.forEach(n => {
                if (n.nodeType === 3 && n.parentElement && n.parentElement.tagName === "STYLE")
                    processNode(n.parentElement);
                else processNode(n);
            });
        });
    }).observe(document, { childList: true, subtree: true, attributes: true, characterData: true, attributeFilter: [...ATTRS, "srcset", "style"] });
    
    console.log("[Proxy] Loaded");
})();
`;

// --- Phase 0 safeguards (2026-12-09) ---
// Rate limiting: native Rate Limiting binding when configured
// (env.PROXY_RATE_LIMITER), with a per-isolate in-memory fallback.
// The fallback is best-effort only: each isolate keeps its own counters.
var RL_FALLBACK = new Map();
function rlFallbackAllow(key, limit, windowMs) {
  const now = Date.now();
  const rec = RL_FALLBACK.get(key);
  if (!rec || now - rec.start >= windowMs) {
    RL_FALLBACK.set(key, { start: now, count: 1 });
    if (RL_FALLBACK.size > 10000) RL_FALLBACK.clear();
    return true;
  }
  rec.count += 1;
  return rec.count <= limit;
}
async function proxyRateLimit(req, env) {
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  if (env && env.PROXY_RATE_LIMITER) {
    try {
      const { success } = await env.PROXY_RATE_LIMITER.limit({ key: ip });
      return success;
    } catch {
      return rlFallbackAllow(ip, 600, 60000);
    }
  }
  return rlFallbackAllow(ip, 600, 60000);
}
// Minimal abuse guard: only http(s), and never proxy to loopback /
// private / link-local addresses (SSRF-style abuse). Normal public
// websites are unaffected.
function isBlockedTarget(targetUrl) {
  let u;
  try { u = new URL(targetUrl); } catch { return true; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return true;
  const h = u.hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const a = +m[1], b = +m[2];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80")) return true;
  return false;
}
__name(proxyRateLimit, "proxyRateLimit");
__name(isBlockedTarget, "isBlockedTarget");


// s_override cache identity (q-bunproxy-promo-0040): the ?v= in rewritten
// HTML is a hash of the script body itself, so a deploy can never leave
// HTML pointing at a stale cached copy under a recycled version string,
// and the response can be immutable. FNV-1a is enough for cache keying.
function overrideVersion() {
  let h = 0x811c9dc5;
  for (let i = 0; i < CLIENT_SCRIPT.length; i++) {
    h ^= CLIENT_SCRIPT.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return "bp" + h.toString(16).padStart(8, "0");
}

function serveOverride(req) {
  const etag = '"' + overrideVersion() + '"';
  if ((req.headers.get("If-None-Match") || "").includes(etag)) {
    return new Response(null, { status: 304, headers: { "ETag": etag, "Cache-Control": "public, max-age=31536000, immutable" } });
  }
  return new Response(CLIENT_SCRIPT, {
    headers: { "Content-Type": "application/javascript", "Cache-Control": "public, max-age=31536000, immutable", "ETag": etag }
  });
}


// ---- Mirror kit (docs/MIRROR.md) ----
// Third parties run their own BunProxy mirror on their own domain.
// SEO equity returns to the official site by construction: every
// mirror landing page canonicals to the official LP, proxied paths
// are noindex (prepareResponse), and the footer links back to the
// official site and s0u7a.net tools. Operator identity comes from
// env vars so a mirror needs no code change: MIRROR_NAME,
// MIRROR_OWNER, MIRROR_CONTACT (abuse contact), OFFICIAL_URL.
const BP_VERSION = "1.0.0";
const BP_OFFICIAL_DEFAULT = "https://bunproxy.s0u7a.f5.si";
// IndexNow ownership key for the official host. The key is public by
// design: it is served at /<key>.txt as proof of host ownership, and
// scripts/indexnow-submit.mjs sends the sitemap URLs with it after
// each deploy. Only the official host serves the default key, so
// mirrors do not share this fingerprint; an operator submitting
// their own host sets INDEXNOW_KEY to their own key instead.
const BP_INDEXNOW_KEY = "0c0a5c14d28ed49265af2b5e4476c515";
function serveIndexNowKey(env, url) {
  const envKey = (env && typeof env.INDEXNOW_KEY === "string" && /^[A-Za-z0-9-]{8,128}$/.test(env.INDEXNOW_KEY.trim()))
    ? env.INDEXNOW_KEY.trim() : null;
  const key = envKey || BP_INDEXNOW_KEY;
  if (url.pathname !== "/" + key + ".txt") return null;
  if (!envKey && url.hostname !== new URL(bpOfficial(env)).hostname)
    return new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain" } });
  return new Response(key + "\n", { headers: { "Content-Type": "text/plain; charset=UTF-8", "Cache-Control": "public, max-age=3600" } });
}
// Distribution tiers (docs/MIRROR.md "Not getting blocklisted all at
// once"): only "official" + "listed" mirrors live in this public
// registry. Reserve mirrors are NEVER committed or served: they sit
// in a private registry (mirrors.private.json, gitignored) and are
// promoted into the listed pool only when a listed mirror dies
// (scripts/check-mirrors.mjs --promote). A public list is a gift to
// filter vendors, so public surfaces show a rotating subset of the
// listed pool, never the whole pool at once.
const BP_MIRRORS = [
  { host: "bunproxy.s0u7a.f5.si", role: "official", owner: "souta-lab", added: "2026-12-09" },
  { host: "proxy.s0u7a.f5.si", role: "listed", owner: "souta-lab", added: "2026-12-09" },
  { host: "go.s0u7a.f5.si", role: "listed", owner: "souta-lab", added: "2026-12-09" },
  { host: "web.s0u7a.f5.si", role: "listed", owner: "souta-lab", added: "2026-12-09" }
];
const BP_PUBLIC_SUBSET = 3;
function bpHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}
// Rotating public subset: official always, plus BP_PUBLIC_SUBSET
// listed mirrors chosen by a daily (UTC) hash rotation, Tor-bridge
// style -- any single scrape of /mirrors, /mirrors.json or the LP
// only ever sees a few addresses, and the set changes daily. The
// /mirrors page itself stays indexable (SEO landing for "bunproxy
// mirror" queries); only the address list rotates.
function bpPublicMirrors(now) {
  const day = (now || new Date()).toISOString().slice(0, 10);
  const official = BP_MIRRORS.filter((m) => m.role === "official");
  const listed = BP_MIRRORS.filter((m) => m.role !== "official")
    .slice().sort((a, b) => bpHash(day + a.host) - bpHash(day + b.host));
  return [...official, ...listed.slice(0, BP_PUBLIC_SUBSET)];
}
// Fingerprint dispersion: every mirror looks slightly different by
// default (accent colour + favicon derived from its own hostname),
// and operators can override title/tagline/accent via env vars.
// Canonical + mandatory footer link stay identical -- those are the
// license/SEO anchors; everything cosmetic disperses so mirrors do
// not share one byte-identical fingerprint for filter vendors.
const BP_ACCENTS = ["#e0332b", "#2563eb", "#059669", "#d97706", "#7c3aed", "#db2777", "#0891b2", "#65a30d"];
function bpAccent(env, url) {
  const v = env && env.MIRROR_ACCENT;
  if (typeof v === "string" && /^#[0-9a-fA-F]{6}$/.test(v.trim())) return v.trim();
  return BP_ACCENTS[bpHash(url ? url.hostname : "bunproxy") % BP_ACCENTS.length];
}
function serveFavicon(env, url) {
  const m = bpMirrorInfo(env, url);
  const letter = bpEscapeHtml(((m.name || m.host || "B").trim()[0] || "B").toUpperCase());
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="${bpAccent(env, url)}"/><text x="32" y="43" font-family="Verdana,sans-serif" font-size="34" font-weight="700" fill="#fff" text-anchor="middle">${letter}</text></svg>`;
  return new Response(svg, { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" } });
}
function bpOfficial(env) {
  const v = env && env.OFFICIAL_URL;
  return (typeof v === "string" && /^https:\/\/[^\s/]+$/.test(v)) ? v : BP_OFFICIAL_DEFAULT;
}
function bpMirrorInfo(env, url) {
  const str = (k) => (env && typeof env[k] === "string" && env[k].trim()) ? env[k].trim().slice(0, 120) : null;
  return {
    name: str("MIRROR_NAME"),
    title: str("MIRROR_TITLE"),
    tagline: str("MIRROR_TAGLINE"),
    owner: str("MIRROR_OWNER"),
    contact: str("MIRROR_CONTACT"),
    host: url ? url.hostname : null,
    official: bpOfficial(env)
  };
}
function bpHealth(env, url) {
  const m = bpMirrorInfo(env, url);
  return new Response(JSON.stringify({
    service: "bunproxy", version: BP_VERSION, protocol: 1,
    host: m.host, name: m.name, owner: m.owner, contact: m.contact,
    official: m.official, mirrors: m.official + "/mirrors",
    canonical: m.official + "/", proxyNoindex: true, ok: true
  }, null, 2), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" } });
}
function bpMirrorListItems() {
  return bpPublicMirrors().map((m) =>
    `                <li><a href="https://${m.host}/">${m.host}</a>${m.role === "official" ? " (main)" : m.role === "reserve" ? " (reserve)" : ""}</li>`
  ).join("\n");
}
function serveMirrors(env, url) {
  const m = bpMirrorInfo(env, url);
  const rows = bpPublicMirrors().map((x) =>
    `                    <tr><td><a href="https://${x.host}/">${x.host}</a></td><td>${x.role}</td><td>${bpEscapeHtml(x.owner)}</td><td>${x.added}</td><td><a href="https://${x.host}/.well-known/bunproxy.json">health</a></td></tr>`
  ).join("\n");
  return new Response(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BunProxy Mirrors — Official Mirror List</title>
<meta name="description" content="Official list of BunProxy mirrors. If one address is blocked on your network, try another mirror — or run your own BunProxy mirror on your own domain.">
<link rel="canonical" href="${m.official}/mirrors">
<meta property="og:title" content="BunProxy Mirrors — Official Mirror List" />
<meta property="og:url" content="${m.official}/mirrors" />
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;line-height:1.6;color:#191b24}table{border-collapse:collapse;width:100%}td,th{border:1px solid #d5d8e1;padding:.45rem .6rem;text-align:left}a{color:#b91c1c}</style>
</head><body>
<h1>BunProxy mirrors</h1>
<p>BunProxy runs at several addresses. If one is blocked on your network, try another — they all open the same service. Community mirrors run by volunteers appear here after registration and a health check. This page shows a rotating selection that changes daily, so a single copy of the list never contains every address.</p>
<table><thead><tr><th>Address</th><th>Role</th><th>Owner</th><th>Since</th><th>Status</th></tr></thead>
<tbody>
${rows}
</tbody></table>
<h2>Run your own mirror</h2>
<p>Anyone can run a BunProxy mirror on their own domain with one Cloudflare Workers deploy. Registered mirrors get listed here and receive traffic when other addresses are blocked. Setup takes a few minutes: see <a href="https://github.com/souta-lab/bunproxy/blob/master/docs/MIRROR.md">the mirror guide</a>.</p>
<p>Languages: ${bpLangLinks(env, "en")}. Community mirrors declare their country and language in the registry, so this list can be filtered by region as it grows.</p>
<p>Machine-readable rotating selection: <a href="/mirrors.json">/mirrors.json</a>. Health endpoint for every mirror: <code>/.well-known/bunproxy.json</code>.</p>
<footer><p><a href="${m.official}/">BunProxy official</a> — free web proxy © <a href="https://github.com/souta-lab">souta-lab</a>. More browser tools at <a href="https://s0u7a.net/en/tools">s0u7a.net tools</a>.</p></footer>
</body></html>`, { headers: { "Content-Type": "text/html; charset=UTF-8", "Cache-Control": "no-store" } });
}
function serveRobots(env, url) {
  const m = bpMirrorInfo(env, url);
  const isOfficial = url.hostname === new URL(m.official).hostname;
  const body = [
    "User-agent: *",
    "Allow: /$",
    "Allow: /mirrors$",
    "Disallow: /proxy",
    "Disallow: /s_override.js",
    ...(isOfficial ? ["", `Sitemap: ${m.official}/sitemap.xml`] : []),
    ""
  ].join("\n");
  return new Response(body, { headers: { "Content-Type": "text/plain; charset=UTF-8", "Cache-Control": "public, max-age=3600" } });
}
function serveSitemap(env, url) {
  const m = bpMirrorInfo(env, url);
  if (url.hostname !== new URL(m.official).hostname)
    return new Response("Sitemap lives on the official host: " + m.official + "/sitemap.xml\n", { status: 404, headers: { "Content-Type": "text/plain" } });
  const urls = ["/", ...Object.keys(BP_LANGS).filter((l) => l !== "en").map((l) => `/${l}/`), "/mirrors"].map((p) => `  <url><loc>${m.official}${p}</loc></url>`).join("\n");
  return new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`,
    { headers: { "Content-Type": "application/xml; charset=UTF-8", "Cache-Control": "public, max-age=3600" } });
}
function serveBadge() {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="150" height="20"><rect width="150" height="20" fill="#191b24"/><rect x="62" width="88" height="20" fill="#e0332b"/><text x="31" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">BunProxy</text><text x="106" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">mirror</text></svg>`;
  return new Response(svg, { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" } });
}


// Landing-page languages. Canonical is per-language on the official
// host; hreflang alternates are reciprocal. Copy is written per
// language around the local search intent (web proxy / unblocked),
// not machine-translated filler. Add a language by adding one entry.
const BP_LANGS = {
  en: { label: "English", title: "BunProxy — Free Web Proxy | Unblock Websites",
    desc: "BunProxy is a free web proxy that unblocks websites blocked at school or work. No sign-up, no install — works on Chromebooks and school PCs. Paste a URL and go.",
    h1: "Free Web Proxy — Unblock Websites",
    tagline: "Blocked at school or work? Paste a URL and open it through BunProxy. It runs on Cloudflare's global edge network, so pages load fast — and there is nothing to install and no account to create.",
    badges: ["100% Free", "No sign-up", "No install", "For Chromebook & school PCs", "Fast — Cloudflare edge"],
    button: "Unblock", tip: "Tip: paste the full URL of the site you want to open, including https://",
    mirrorsH: "Blocked? Try a mirror", faqH: "FAQ" },
  ja: { label: "日本語", title: "BunProxy — 無料Webプロキシ | ブロックされたサイトを開く",
    desc: "BunProxyは登録不要・インストール不要の無料Webプロキシです。学校や職場でブロックされたサイトのURLを貼るだけで開けます。Chromebookや学校PCでも使えます。",
    h1: "無料Webプロキシ — ブロックされたサイトを開く",
    tagline: "学校や職場で開けないサイトも、URLを貼ればBunProxy経由で開けます。Cloudflareの世界中のエッジで動くので速く、インストールもアカウント作成も不要です。",
    badges: ["完全無料", "登録不要", "インストール不要", "Chromebook・学校PC対応", "Cloudflareエッジで高速"],
    button: "開く", tip: "開きたいサイトのURLを https:// からすべて貼ってください。",
    mirrorsH: "ブロックされたらミラーへ", faqH: "よくある質問" },
  es: { label: "Español", title: "BunProxy — Proxy web gratis | Desbloquea sitios web",
    desc: "BunProxy es un proxy web gratis para abrir sitios bloqueados en la escuela o el trabajo. Sin registro y sin instalar nada; funciona en Chromebooks y PCs escolares.",
    h1: "Proxy web gratis — desbloquea sitios web",
    tagline: "¿Un sitio bloqueado en la escuela o el trabajo? Pega la URL y ábrelo a través de BunProxy. Funciona en la red global de Cloudflare, así que carga rápido, sin instalar nada ni crear una cuenta.",
    badges: ["100% gratis", "Sin registro", "Sin instalar", "Para Chromebook y PCs escolares", "Rápido — red de Cloudflare"],
    button: "Desbloquear", tip: "Pega la URL completa del sitio que quieres abrir, con https:// incluido.",
    mirrorsH: "¿Bloqueado? Prueba un espejo", faqH: "Preguntas frecuentes" },
  pt: { label: "Português", title: "BunProxy — Proxy web grátis | Desbloqueie sites",
    desc: "O BunProxy é um proxy web grátis para abrir sites bloqueados na escola ou no trabalho. Sem cadastro e sem instalar nada; funciona em Chromebooks e PCs da escola.",
    h1: "Proxy web grátis — desbloqueie sites",
    tagline: "Site bloqueado na escola ou no trabalho? Cole a URL e abra pelo BunProxy. Ele roda na rede global da Cloudflare, então carrega rápido, sem instalar nada e sem criar conta.",
    badges: ["100% grátis", "Sem cadastro", "Sem instalar", "Para Chromebook e PCs da escola", "Rápido — rede Cloudflare"],
    button: "Desbloquear", tip: "Cole a URL completa do site que você quer abrir, incluindo https://.",
    mirrorsH: "Bloqueado? Tente um espelho", faqH: "Perguntas frequentes" },
  fr: { label: "Français", title: "BunProxy — Proxy web gratuit | Débloquez des sites",
    desc: "BunProxy est un proxy web gratuit pour ouvrir les sites bloqués à l'école ou au travail. Sans inscription ni installation ; fonctionne sur Chromebook et PC d'école.",
    h1: "Proxy web gratuit — débloquez des sites",
    tagline: "Un site bloqué à l'école ou au travail ? Collez l'URL et ouvrez-le via BunProxy. Il tourne sur le réseau mondial de Cloudflare, donc il charge vite, sans rien installer ni créer de compte.",
    badges: ["100 % gratuit", "Sans inscription", "Sans installation", "Chromebook et PC d'école", "Rapide — réseau Cloudflare"],
    button: "Débloquer", tip: "Collez l'URL complète du site à ouvrir, https:// compris.",
    mirrorsH: "Bloqué ? Essayez un miroir", faqH: "Questions fréquentes" },
  de: { label: "Deutsch", title: "BunProxy — Kostenloser Web-Proxy | Websites entsperren",
    desc: "BunProxy ist ein kostenloser Web-Proxy für in Schule oder Arbeit blockierte Websites. Ohne Anmeldung und Installation; läuft auf Chromebooks und Schul-PCs.",
    h1: "Kostenloser Web-Proxy — Websites entsperren",
    tagline: "In der Schule oder bei der Arbeit blockiert? URL einfügen und über BunProxy öffnen. Läuft auf Cloudflares globalem Edge-Netz, also schnell — ohne Installation und ohne Konto.",
    badges: ["100 % kostenlos", "Ohne Anmeldung", "Ohne Installation", "Für Chromebook & Schul-PCs", "Schnell — Cloudflare-Edge"],
    button: "Entsperren", tip: "Füge die vollständige URL der Website ein, inklusive https://.",
    mirrorsH: "Blockiert? Spiegel probieren", faqH: "Häufige Fragen" }
};
// Landing-page body copy per language. English is the source text;
// other languages are written around the local search intent
// (proxy / unblock / school filter), not word-for-word filler.
const BP_BODY = {
  en: {
    howH: "How it works",
    steps: [
      ["Paste a URL", "Enter the address of the blocked website in the box above."],
      ["We fetch it for you", "BunProxy loads the page from Cloudflare's edge and rewrites its links, forms and cookies so they keep working inside the proxy."],
      ["Browse freely", "The site opens in the same tab. To your network, you are only visiting BunProxy."]
    ],
    whyH: "Why BunProxy",
    features: [
      ["Handles messy URLs", "Complex URLs, redirects and query strings are parsed and normalized, so those links keep working here."],
      ["Cookies & forms keep working", "Cookies are relayed through the proxy and stored only in your own browser, and forms are rewritten to submit through BunProxy — so many login-style sites stay usable."],
      ["Scripts stay in the proxy", "A lightweight client script rewrites page requests as you browse, keeping you inside the proxy instead of leaking back to the original site."],
      ["Built on web standards", "Implemented entirely with web-standard APIs — minimal code, minimal dependencies, nothing extra running in between."],
      ["Minimal by design", "The whole service is a single file. Lightweight, fast, and easy to audit on GitHub."],
      ["Powered by Cloudflare Workers", "Runs on Cloudflare Workers at the edge, close to you — not on a single crowded proxy server."]
    ],
    faq: [
      ["Is BunProxy really free?", "Yes. There is no sign-up, no premium tier and no install. Paste a URL and go."],
      ["Does it work at school or on a Chromebook?", "BunProxy runs entirely in the browser — no extensions, no downloads, no admin rights — so it works on Chromebooks and locked-down school or work PCs, as long as this site itself is reachable. If this address ever gets blocked, try one of the mirror addresses below."],
      ["What does BunProxy log?", "BunProxy has no accounts and does not store your browsing history or the URLs you visit in a database. Cookies from sites you visit are stored only in your own browser's local storage, never on our side. Requests do pass through Cloudflare's network to fetch pages, where standard delivery and security processing applies."],
      ["Is it safe?", "Traffic between you and BunProxy is encrypted with HTTPS. Like any free web proxy, though, it is best for everyday browsing — please do not use it for banking, password managers or other highly sensitive accounts."],
      ["Why doesn't a site load?", "Some sites actively detect and block proxies. Video streaming services such as YouTube block web proxies, so video playback usually will not work here. If a page fails, try again later or try a mirror below."]
    ],
    mirrorsP: "BunProxy runs at several addresses. If one is blocked on your network, try another — they all open the same service.",
    mirrorsMore: ["More addresses (rotating daily): ", "BunProxy mirrors", ". Want to help? ", "Run your own mirror", " on your domain — it takes one deploy."],
    status: ["Status:", "Some advanced protocol extensions (ALPN/HSTS) are intentionally disabled, and HTTP/3 / QUIC are not supported yet. Many major websites work, though some sites actively block proxies. Found a problem? Report it on GitHub: "],
    footerTools: ["More free browser tools: ", "URL parser", "HTTP status codes", "all tools at s0u7a.net"],
    operated: "This mirror{name} is operated by {owner}{contact}.",
    abuse: " — abuse contact: "
  },
  ja: {
    howH: "使い方",
    steps: [
      ["URLを貼る", "ブロックされたサイトのアドレスを、上の欄に入力してください。"],
      ["代わりに取得します", "BunProxyがCloudflareのエッジからページを読み込み、リンク・フォーム・Cookieをプロキシ内で動くよう書き換えます。"],
      ["そのまま閲覧", "サイトは同じタブで開きます。ネットワーク側からは、BunProxyを見ているようにしか見えません。"]
    ],
    whyH: "BunProxyが選ばれる理由",
    features: [
      ["複雑なURLにも対応", "リダイレクトやクエリ文字列を含むURLも解析・正規化するので、リンクがそのまま使えます。"],
      ["Cookieとフォームが使える", "Cookieはプロキシ経由で中継され、保存先はあなたのブラウザ内だけです。フォームもBunProxy経由で送信されるよう書き換えるので、ログインが必要なサイトも多く使えます。"],
      ["スクリプトもプロキシ内に", "軽量なクライアントスクリプトが閲覧中のリクエストを書き換え、元のサイトへ漏れ戻らずプロキシ内に留まります。"],
      ["Web標準で実装", "Web標準APIだけで実装しています。余計な依存関係がなく、間に入るものも最小限です。"],
      ["シンプルな設計", "サービス全体が1ファイルです。軽くて速く、GitHubで中身を確認できます。"],
      ["Cloudflare Workersで動作", "混雑した単一のプロキシサーバーではなく、あなたの近くにあるCloudflareのエッジで動きます。"]
    ],
    faq: [
      ["本当に無料ですか？", "はい。登録も有料プランもインストールもありません。URLを貼るだけです。"],
      ["学校やChromebookでも使えますか？", "BunProxyはブラウザだけで動きます。拡張機能もダウンロードも管理者権限も不要なので、Chromebookや制限の厳しい学校・職場のPCでも、このサイト自体に届く限り使えます。このアドレスがブロックされたら、下のミラーアドレスを試してください。"],
      ["何が記録されますか？", "アカウントはなく、閲覧履歴や訪問したURLをデータベースに保存しません。訪問先サイトのCookieはあなたのブラウザのローカルストレージにだけ保存され、こちら側には残りません。ページ取得のリクエストはCloudflareのネットワークを通り、通常の配信・セキュリティ処理が適用されます。"],
      ["安全ですか？", "あなたとBunProxyの間の通信はHTTPSで暗号化されます。ただ、無料Webプロキシ全般と同じく日常の閲覧向けです。銀行やパスワードマネージャーなど、特に重要なアカウントには使わないでください。"],
      ["サイトが開けないのはなぜですか？", "一部のサイトはプロキシを検出してブロックします。YouTubeなどの動画配信サービスはWebプロキシをブロックするため、動画再生は通常できません。開けない場合は、時間をおくか下のミラーを試してください。"]
    ],
    mirrorsP: "BunProxyは複数のアドレスで動いています。1つがあなたのネットワークでブロックされていたら、別のアドレスを試してください。どれも同じサービスです。",
    mirrorsMore: ["その他のアドレス（毎日入れ替わります）: ", "BunProxyミラー一覧", "。協力してくれる人は、自分のドメインで", "ミラーを立てる", "ことができます。デプロイ1回で完了します。"],
    status: ["現在の状態:", "一部の高度なプロトコル拡張（ALPN/HSTS）は意図的に無効化しており、HTTP/3 / QUICにはまだ対応していません。多くの主要サイトは使えますが、プロキシを積極的にブロックするサイトもあります。問題を見つけたらGitHubで報告してください: "],
    footerTools: ["無料ブラウザツール: ", "URLパーサー", "HTTPステータスコード", "s0u7a.netのツール一覧"],
    operated: "このミラー{name}の運営者は{owner}です{contact}。",
    abuse: "（通報先: {contact}）"
  },
  es: {
    howH: "Cómo funciona",
    steps: [
      ["Pega una URL", "Escribe la dirección del sitio bloqueado en el cuadro de arriba."],
      ["Lo cargamos por ti", "BunProxy carga la página desde la red de Cloudflare y reescribe sus enlaces, formularios y cookies para que sigan funcionando dentro del proxy."],
      ["Navega sin bloqueos", "El sitio se abre en la misma pestaña. Para tu red, solo estás visitando BunProxy."]
    ],
    whyH: "Por qué BunProxy",
    features: [
      ["Maneja URLs complicadas", "Las URLs complejas, las redirecciones y los parámetros se analizan y normalizan, así que esos enlaces siguen funcionando aquí."],
      ["Cookies y formularios funcionan", "Las cookies pasan por el proxy y se guardan solo en tu navegador, y los formularios se reescriben para enviarse a través de BunProxy, así que muchos sitios con inicio de sesión siguen siendo utilizables."],
      ["Los scripts se quedan en el proxy", "Un script ligero reescribe las peticiones mientras navegas, manteniéndote dentro del proxy en lugar de volver al sitio original."],
      ["Basado en estándares web", "Implementado solo con APIs estándar de la web: código mínimo, dependencias mínimas y nada extra en el medio."],
      ["Mínimo por diseño", "Todo el servicio es un solo archivo. Ligero, rápido y fácil de auditar en GitHub."],
      ["Con Cloudflare Workers", "Funciona en Cloudflare Workers, cerca de ti, no en un único servidor proxy saturado."]
    ],
    faq: [
      ["¿BunProxy es realmente gratis?", "Sí. No hay registro, ni plan premium, ni nada que instalar. Pega una URL y listo."],
      ["¿Funciona en la escuela o en un Chromebook?", "BunProxy funciona solo en el navegador: sin extensiones, sin descargas y sin permisos de administrador. Por eso funciona en Chromebooks y en PCs escolares o de trabajo muy restringidos, mientras este sitio sea accesible. Si esta dirección se bloquea, prueba una de las direcciones espejo de abajo."],
      ["¿Qué registra BunProxy?", "BunProxy no tiene cuentas y no guarda tu historial ni las URLs que visitas en una base de datos. Las cookies de los sitios que visitas se guardan solo en el almacenamiento local de tu navegador, nunca de nuestro lado. Las peticiones sí pasan por la red de Cloudflare para cargar las páginas, donde se aplica el procesamiento habitual de entrega y seguridad."],
      ["¿Es seguro?", "El tráfico entre tú y BunProxy va cifrado con HTTPS. Aun así, como cualquier proxy web gratis, es mejor para la navegación diaria: no lo uses para bancos, gestores de contraseñas ni cuentas especialmente sensibles."],
      ["¿Por qué no carga un sitio?", "Algunos sitios detectan y bloquean los proxies activamente. Los servicios de video como YouTube bloquean los proxies web, así que la reproducción de video normalmente no funcionará aquí. Si una página falla, inténtalo más tarde o prueba un espejo de abajo."]
    ],
    mirrorsP: "BunProxy funciona en varias direcciones. Si una está bloqueada en tu red, prueba otra: todas abren el mismo servicio.",
    mirrorsMore: ["Más direcciones (rotan a diario): ", "espejos de BunProxy", ". ¿Quieres ayudar? ", "Crea tu propio espejo", " en tu dominio: basta un despliegue."],
    status: ["Estado:", "Algunas extensiones avanzadas de protocolo (ALPN/HSTS) están desactivadas a propósito, y HTTP/3 / QUIC aún no son compatibles. Muchos sitios importantes funcionan, aunque algunos bloquean los proxies activamente. ¿Encontraste un problema? Repórtalo en GitHub: "],
    footerTools: ["Más herramientas gratis en el navegador: ", "analizador de URL", "códigos de estado HTTP", "todas las herramientas en s0u7a.net"],
    operated: "Este espejo{name} lo opera {owner}{contact}.",
    abuse: " — contacto de abuso: "
  },
  pt: {
    howH: "Como funciona",
    steps: [
      ["Cole uma URL", "Digite o endereço do site bloqueado na caixa acima."],
      ["Buscamos para você", "O BunProxy carrega a página pela rede da Cloudflare e reescreve links, formulários e cookies para que continuem funcionando dentro do proxy."],
      ["Navegue sem bloqueio", "O site abre na mesma aba. Para a sua rede, você está visitando apenas o BunProxy."]
    ],
    whyH: "Por que o BunProxy",
    features: [
      ["Lida com URLs complicadas", "URLs complexas, redirecionamentos e parâmetros são analisados e normalizados, então esses links continuam funcionando aqui."],
      ["Cookies e formulários funcionam", "Os cookies passam pelo proxy e ficam salvos só no seu navegador, e os formulários são reescritos para enviar pelo BunProxy — assim, muitos sites com login continuam utilizáveis."],
      ["Scripts ficam no proxy", "Um script leve reescreve as requisições enquanto você navega, mantendo você dentro do proxy em vez de voltar ao site original."],
      ["Feito com padrões da web", "Implementado só com APIs padrão da web: código mínimo, dependências mínimas e nada extra no caminho."],
      ["Mínimo por design", "O serviço inteiro é um único arquivo. Leve, rápido e fácil de auditar no GitHub."],
      ["Com Cloudflare Workers", "Roda no Cloudflare Workers, perto de você — não em um único servidor proxy lotado."]
    ],
    faq: [
      ["O BunProxy é realmente grátis?", "Sim. Não há cadastro, plano premium nem instalação. Cole uma URL e pronto."],
      ["Funciona na escola ou no Chromebook?", "O BunProxy roda só no navegador — sem extensões, sem downloads e sem permissões de administrador. Por isso funciona em Chromebooks e PCs bem restritos da escola ou do trabalho, enquanto este site estiver acessível. Se este endereço for bloqueado, tente um dos espelhos abaixo."],
      ["O que o BunProxy registra?", "O BunProxy não tem contas e não guarda seu histórico nem as URLs que você visita em um banco de dados. Os cookies dos sites visitados ficam só no armazenamento local do seu navegador, nunca do nosso lado. As requisições passam pela rede da Cloudflare para carregar as páginas, onde vale o processamento comum de entrega e segurança."],
      ["É seguro?", "O tráfego entre você e o BunProxy é criptografado com HTTPS. Mesmo assim, como qualquer proxy web grátis, ele é melhor para a navegação do dia a dia — não use para bancos, gerenciadores de senhas ou contas muito sensíveis."],
      ["Por que um site não carrega?", "Alguns sites detectam e bloqueiam proxies ativamente. Serviços de vídeo como o YouTube bloqueiam proxies web, então a reprodução de vídeo normalmente não funciona aqui. Se uma página falhar, tente mais tarde ou use um espelho abaixo."]
    ],
    mirrorsP: "O BunProxy funciona em vários endereços. Se um estiver bloqueado na sua rede, tente outro — todos abrem o mesmo serviço.",
    mirrorsMore: ["Mais endereços (rodízio diário): ", "espelhos do BunProxy", ". Quer ajudar? ", "Crie seu próprio espelho", " no seu domínio — é um único deploy."],
    status: ["Status:", "Algumas extensões avançadas de protocolo (ALPN/HSTS) estão desativadas de propósito, e HTTP/3 / QUIC ainda não são suportados. Muitos sites importantes funcionam, embora alguns bloqueiem proxies ativamente. Achou um problema? Reporte no GitHub: "],
    footerTools: ["Mais ferramentas grátis no navegador: ", "analisador de URL", "códigos de status HTTP", "todas as ferramentas em s0u7a.net"],
    operated: "Este espelho{name} é operado por {owner}{contact}.",
    abuse: " — contato para abuso: "
  },
  fr: {
    howH: "Comment ça marche",
    steps: [
      ["Collez une URL", "Entrez l'adresse du site bloqué dans le champ ci-dessus."],
      ["On la charge pour vous", "BunProxy charge la page depuis le réseau Cloudflare et réécrit ses liens, formulaires et cookies pour qu'ils continuent de fonctionner dans le proxy."],
      ["Naviguez librement", "Le site s'ouvre dans le même onglet. Pour votre réseau, vous ne visitez que BunProxy."]
    ],
    whyH: "Pourquoi BunProxy",
    features: [
      ["Gère les URL compliquées", "Les URL complexes, redirections et paramètres sont analysés et normalisés, donc ces liens continuent de fonctionner ici."],
      ["Cookies et formulaires fonctionnent", "Les cookies transitent par le proxy et ne sont stockés que dans votre navigateur, et les formulaires sont réécrits pour être envoyés via BunProxy — beaucoup de sites avec connexion restent donc utilisables."],
      ["Les scripts restent dans le proxy", "Un script léger réécrit les requêtes pendant la navigation, pour vous garder dans le proxy au lieu de revenir au site d'origine."],
      ["Basé sur les standards du web", "Implémenté uniquement avec les API standard du web : code minimal, dépendances minimales, rien de superflu entre les deux."],
      ["Minimal par conception", "Tout le service tient en un seul fichier. Léger, rapide et facile à auditer sur GitHub."],
      ["Propulsé par Cloudflare Workers", "Tourne sur Cloudflare Workers, près de chez vous — pas sur un seul serveur proxy surchargé."]
    ],
    faq: [
      ["BunProxy est-il vraiment gratuit ?", "Oui. Pas d'inscription, pas d'offre premium, rien à installer. Collez une URL et c'est parti."],
      ["Ça marche à l'école ou sur un Chromebook ?", "BunProxy fonctionne entièrement dans le navigateur — sans extension, sans téléchargement, sans droits d'administrateur. Il marche donc sur Chromebook et sur les PC d'école ou de travail très verrouillés, tant que ce site reste accessible. Si cette adresse est bloquée un jour, essayez un des miroirs ci-dessous."],
      ["Qu'est-ce que BunProxy enregistre ?", "BunProxy n'a pas de comptes et ne stocke ni votre historique ni les URL visitées dans une base de données. Les cookies des sites visités ne sont stockés que dans le stockage local de votre navigateur, jamais de notre côté. Les requêtes passent par le réseau Cloudflare pour charger les pages, où s'applique le traitement habituel de diffusion et de sécurité."],
      ["Est-ce sûr ?", "Le trafic entre vous et BunProxy est chiffré en HTTPS. Comme tout proxy web gratuit, il convient surtout à la navigation quotidienne — ne l'utilisez pas pour la banque, les gestionnaires de mots de passe ou les comptes très sensibles."],
      ["Pourquoi un site ne se charge-t-il pas ?", "Certains sites détectent et bloquent activement les proxies. Les services vidéo comme YouTube bloquent les proxies web, donc la lecture vidéo ne fonctionnera généralement pas ici. Si une page échoue, réessayez plus tard ou essayez un miroir ci-dessous."]
    ],
    mirrorsP: "BunProxy fonctionne à plusieurs adresses. Si l'une est bloquée sur votre réseau, essayez-en une autre — elles ouvrent toutes le même service.",
    mirrorsMore: ["Plus d'adresses (rotation quotidienne) : ", "miroirs BunProxy", ". Vous voulez aider ? ", "Lancez votre propre miroir", " sur votre domaine — un seul déploiement suffit."],
    status: ["État :", "Certaines extensions de protocole avancées (ALPN/HSTS) sont volontairement désactivées, et HTTP/3 / QUIC ne sont pas encore pris en charge. Beaucoup de grands sites fonctionnent, même si certains bloquent activement les proxies. Un problème ? Signalez-le sur GitHub : "],
    footerTools: ["Plus d'outils gratuits dans le navigateur : ", "analyseur d'URL", "codes de statut HTTP", "tous les outils sur s0u7a.net"],
    operated: "Ce miroir{name} est exploité par {owner}{contact}.",
    abuse: " — contact abus : "
  },
  de: {
    howH: "So funktioniert es",
    steps: [
      ["URL einfügen", "Gib die Adresse der blockierten Website in das Feld oben ein."],
      ["Wir laden sie für dich", "BunProxy lädt die Seite über Cloudflares Edge-Netz und schreibt Links, Formulare und Cookies so um, dass sie im Proxy weiter funktionieren."],
      ["Frei surfen", "Die Website öffnet sich im selben Tab. Für dein Netzwerk besuchst du nur BunProxy."]
    ],
    whyH: "Warum BunProxy",
    features: [
      ["Kommt mit schwierigen URLs klar", "Komplexe URLs, Weiterleitungen und Query-Strings werden geparst und normalisiert, damit diese Links hier weiter funktionieren."],
      ["Cookies & Formulare funktionieren", "Cookies werden durch den Proxy weitergegeben und nur in deinem Browser gespeichert, und Formulare werden so umgeschrieben, dass sie über BunProxy senden — viele Websites mit Login bleiben so nutzbar."],
      ["Skripte bleiben im Proxy", "Ein leichtes Client-Skript schreibt Anfragen beim Surfen um und hält dich im Proxy, statt zum Original zurückzuleiten."],
      ["Auf Webstandards gebaut", "Nur mit Webstandard-APIs umgesetzt — minimaler Code, minimale Abhängigkeiten, nichts Überflüssiges dazwischen."],
      ["Minimal im Design", "Der ganze Dienst ist eine einzige Datei. Leicht, schnell und auf GitHub leicht zu prüfen."],
      ["Mit Cloudflare Workers", "Läuft auf Cloudflare Workers am Edge, nah bei dir — nicht auf einem einzelnen überfüllten Proxy-Server."]
    ],
    faq: [
      ["Ist BunProxy wirklich kostenlos?", "Ja. Keine Anmeldung, kein Premium-Tarif, keine Installation. URL einfügen und los."],
      ["Funktioniert es in der Schule oder auf einem Chromebook?", "BunProxy läuft komplett im Browser — keine Erweiterungen, keine Downloads, keine Admin-Rechte. Deshalb funktioniert es auf Chromebooks und stark eingeschränkten Schul- oder Arbeits-PCs, solange diese Seite selbst erreichbar ist. Falls diese Adresse einmal blockiert wird, probiere eine der Spiegel-Adressen unten."],
      ["Was protokolliert BunProxy?", "BunProxy hat keine Konten und speichert weder deinen Verlauf noch die besuchten URLs in einer Datenbank. Cookies besuchter Websites werden nur im lokalen Speicher deines Browsers abgelegt, nie bei uns. Anfragen laufen zum Laden der Seiten über Cloudflares Netzwerk, wo die übliche Auslieferungs- und Sicherheitsverarbeitung gilt."],
      ["Ist es sicher?", "Der Verkehr zwischen dir und BunProxy ist per HTTPS verschlüsselt. Wie jeder kostenlose Web-Proxy eignet er sich aber vor allem fürs alltägliche Surfen — bitte nicht für Banking, Passwortmanager oder andere besonders sensible Konten nutzen."],
      ["Warum lädt eine Website nicht?", "Manche Websites erkennen und blockieren Proxys aktiv. Video-Dienste wie YouTube blockieren Web-Proxys, daher funktioniert Videowiedergabe hier meist nicht. Wenn eine Seite fehlschlägt, versuche es später noch einmal oder nimm einen Spiegel unten."]
    ],
    mirrorsP: "BunProxy läuft unter mehreren Adressen. Ist eine in deinem Netzwerk blockiert, probiere eine andere — alle öffnen denselben Dienst.",
    mirrorsMore: ["Weitere Adressen (täglicher Wechsel): ", "BunProxy-Spiegel", ". Willst du helfen? ", "Betreibe deinen eigenen Spiegel", " auf deiner Domain — ein Deploy genügt."],
    status: ["Status:", "Einige fortgeschrittene Protokoll-Erweiterungen (ALPN/HSTS) sind absichtlich deaktiviert, und HTTP/3 / QUIC werden noch nicht unterstützt. Viele große Websites funktionieren, manche blockieren Proxys aber aktiv. Problem gefunden? Melde es auf GitHub: "],
    footerTools: ["Mehr kostenlose Browser-Tools: ", "URL-Parser", "HTTP-Statuscodes", "alle Tools auf s0u7a.net"],
    operated: "Dieser Spiegel{name} wird von {owner} betrieben{contact}.",
    abuse: " — Missbrauchskontakt: "
  }
};

function bpLang(env, url) {
  const seg = url ? url.pathname.split("/")[1] : "";
  if (BP_LANGS[seg]) return seg;
  const d = env && env.MIRROR_LANG;
  return BP_LANGS[d] ? d : "en";
}
function bpLangPath(lang) { return lang === "en" ? "/" : `/${lang}/`; }
function bpHreflang(env) {
  const o = bpOfficial(env);
  return Object.keys(BP_LANGS).map((l) =>
    `      <link rel="alternate" hreflang="${l}" href="${o}${bpLangPath(l)}">`).join("\n") +
    `\n      <link rel="alternate" hreflang="x-default" href="${o}/">`;
}
function bpLangLinks(env, current) {
  return Object.entries(BP_LANGS).map(([l, v]) =>
    l === current ? `<strong>${v.label}</strong>` : `<a href="${bpLangPath(l)}" hreflang="${l}">${v.label}</a>`).join(" · ");
}
// Ads (docs/ADS.md): never injected into proxied pages. Slots live on
// the landing page and an optional pre-proxy interstitial only.
// Operator slot = MIRROR_AD_HTML (their revenue, their network rules);
// official slot = OFFICIAL_AD_HTML (project's, set only on official
// hosts). Both empty by default: no ads until configured.
function bpAdSlot(env, key) {
  const v = env && env[key];
  if (typeof v !== "string" || !v.trim()) return "";
  return `<div class="ad-slot" aria-label="Advertisement">${v}</div>`;
}
function bpInterstitialSecs(env) {
  const n = parseInt(env && env.INTERSTITIAL_SECONDS, 10);
  return Number.isFinite(n) ? Math.min(5, Math.max(0, n)) : 0;
}
function serveGo(env, url) {
  const target = url.searchParams.get("targetUrl") || "";
  let dest = "/";
  try { const t = new URL(target); if (t.protocol === "http:" || t.protocol === "https:") dest = "/proxy?targetUrl=" + encodeURIComponent(t.href); } catch {}
  const secs = bpInterstitialSecs(env);
  if (!secs || dest === "/") return new Response(null, { status: 302, headers: { Location: dest, "Cache-Control": "no-store" } });
  return new Response(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Opening via BunProxy…</title><meta name="robots" content="noindex, nofollow">
<meta http-equiv="refresh" content="${secs};url=${bpEscapeHtml(dest)}">
<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:3rem auto;padding:0 1rem;text-align:center}</style></head>
<body><p>Opening your site through BunProxy in <span id="n">${secs}</span>s… <a href="${bpEscapeHtml(dest)}">Continue now</a></p>
${bpAdSlot(env, "MIRROR_AD_HTML")}${bpAdSlot(env, "OFFICIAL_AD_HTML")}
<script>let n=${secs};setInterval(()=>{n--;const e=document.getElementById("n");if(e&&n>=0)e.textContent=n;},1000);</script>
</body></html>`, { headers: { "Content-Type": "text/html; charset=UTF-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow" } });
}

function serveRoot(env, url) {
  const bpM = bpMirrorInfo(env, url);
  const bpL = bpLang(env, url);
  const bpT = BP_LANGS[bpL];
  const bpB = BP_BODY[bpL] || BP_BODY.en;
  // s0u7a.net tools exist in ja (root) and en only; other LP languages
  // fall back to the English tools index.
  const bpToolsBase = bpL === "ja" ? "https://s0u7a.net/tools" : "https://s0u7a.net/en/tools";
  const bpTitle = bpM.title || (bpM.name ? `${bpM.name} — ${bpT.title}` : bpT.title);
  const bpTagline = bpM.tagline || bpT.tagline;
  const bpAccentColor = bpAccent(env, url);
  return new Response(`
    <!DOCTYPE html>
    <html lang="${bpL}">
    <head>
      <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>${bpEscapeHtml(bpTitle)}</title>
      <meta name="description" content="${bpT.desc}">
      <link rel="canonical" href="${bpM.official}${bpLangPath(bpL)}">
${bpHreflang(env)}
      <meta property="og:site_name" content="BunProxy" />
      <meta property="og:type" content="website" />
      <meta property="og:title" content="${bpEscapeHtml(bpTitle)}" />
      <meta property="og:description" content="${bpT.desc}" />
      <meta property="og:url" content="${bpM.official}${bpLangPath(bpL)}" />
      <meta property="og:locale" content="${{en:"en_US",ja:"ja_JP",es:"es_ES",pt:"pt_BR",fr:"fr_FR",de:"de_DE"}[bpL]}" />
      <meta name="twitter:card" content="summary" />
      <link rel="icon" href="/favicon.svg" type="image/svg+xml">
      <script type="application/ld+json">
        {"@context": "https://schema.org", "@type": "WebSite", "name": "BunProxy", "url": "${bpM.official}${bpLangPath(bpL)}", "inLanguage": "${bpL}", "description": ${JSON.stringify(bpT.desc)}}
      </script>
      <style>
        :root {
            --paper: #f4f5f8;
            --surface: #ffffff;
            --ink: #191b24;
            --muted: #555967;
            --line: #d5d8e1;
            --heat: ${bpAccentColor};
            --font-body: system-ui, -apple-system, BlinkMacSystemFont, "Hiragino Sans", "Noto Sans JP", "Yu Gothic", Meiryo, sans-serif;
            --font-mono: ui-monospace, "SFMono-Regular", Consolas, "Liberation Mono", monospace;
        }
        * { box-sizing: border-box; }
        body {
            font-family: var(--font-body);
            background: var(--paper);
            color: var(--ink);
            margin: 0;
            display: flex;
            flex-direction: column;
            align-items: center;
            min-height: 100vh;
            line-height: 1.8;
            -webkit-font-smoothing: antialiased;
        }
        ::selection { background: var(--ink); color: var(--paper); }
        .container {
            width: min(100% - 48px, 800px);
            padding: 64px 0 0;
            text-align: left;
        }
        .logo-container { margin-bottom: 28px; }
        .logo {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 56px;
            height: 56px;
            border: 1.5px solid var(--ink);
            border-radius: 6px 18px 6px 18px;
            font-family: var(--font-mono);
            font-weight: 700;
            font-size: 1.05rem;
            letter-spacing: 0.06em;
            color: var(--ink);
        }
        .brand { font-family: var(--font-mono); font-size: 0.8rem; letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted); margin: 0 0 10px; }
        h1 {
            font-size: clamp(2rem, 6vw, 2.9rem);
            font-weight: 720;
            letter-spacing: -0.04em;
            line-height: 1.2;
            margin: 0 0 14px;
            color: var(--ink);
        }
        h2 {
            font-size: 1.15rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            margin: 0 0 16px;
            color: var(--ink);
        }
        .tagline {
            font-size: 0.98rem;
            color: var(--muted);
            margin: 0 0 28px;
            line-height: 1.9;
            max-width: 620px;
        }
        .badges { display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 32px; padding: 0; list-style: none; }
        .badges li {
            font-size: 0.8rem;
            font-weight: 650;
            border: 1px solid var(--line);
            background: var(--surface);
            border-radius: 999px;
            padding: 4px 14px;
        }
        .search-box {
            background: var(--surface);
            padding: 24px;
            border: 1px solid var(--line);
            border-radius: 8px;
            margin-bottom: 56px;
        }
        .search-box p { margin: 0 0 12px; font-size: 0.85rem; color: var(--muted); }
        form { display: flex; gap: 12px; }
        input {
            flex: 1;
            min-width: 0;
            padding: 12px 14px;
            background: var(--paper);
            border: 1px solid var(--line);
            border-radius: 4px;
            color: var(--ink);
            font-family: inherit;
            font-size: 1rem;
            outline: none;
        }
        input:focus { border-color: var(--ink); }
        button {
            padding: 12px 26px;
            background: var(--heat);
            color: #fff;
            border: none;
            border-radius: 4px 14px 4px 14px;
            font-family: inherit;
            font-size: 0.95rem;
            font-weight: 700;
            letter-spacing: 0.02em;
            cursor: pointer;
            white-space: nowrap;
        }
        button:hover { background: #c2271f; }
        section { margin-bottom: 48px; }
        .steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0 32px; }
        .step { border-top: 1px solid var(--line); padding: 16px 0 18px; }
        .step .num { font-family: var(--font-mono); font-size: 0.78rem; color: var(--heat); font-weight: 700; }
        .step h3 { margin: 4px 0 6px; font-size: 0.95rem; font-weight: 650; }
        .step p { font-size: 0.88rem; color: var(--muted); margin: 0; line-height: 1.85; }
        .features {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 0 32px;
            text-align: left;
        }
        .feature-card {
            border-top: 1px solid var(--line);
            padding: 18px 0 20px;
        }
        .feature-card h3 {
            margin: 0 0 8px;
            font-size: 0.95rem;
            font-weight: 650;
            letter-spacing: -0.02em;
            color: var(--ink);
        }
        .feature-card p { font-size: 0.88rem; color: var(--muted); margin: 0; line-height: 1.85; }
        .faq { border-top: 1px solid var(--line); }
        .faq details { border-bottom: 1px solid var(--line); padding: 14px 0; }
        .faq summary { font-weight: 650; font-size: 0.95rem; cursor: pointer; }
        .faq p { font-size: 0.88rem; color: var(--muted); margin: 8px 0 4px; line-height: 1.85; }
        .mirrors {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 20px 24px;
            margin-bottom: 48px;
        }
        .mirrors h2 { margin-bottom: 8px; }
        .mirrors p { font-size: 0.88rem; color: var(--muted); margin: 0 0 10px; }
        .mirrors ul { margin: 0; padding-left: 1.2em; font-family: var(--font-mono); font-size: 0.85rem; }
        .mirrors a { color: var(--ink); }
        .limitations {
            font-size: 0.8rem;
            color: var(--muted);
            margin-bottom: 2rem;
            border-top: 1px solid var(--line);
            padding-top: 1rem;
            width: 100%;
        }
        footer {
            margin-top: auto;
            width: min(100% - 48px, 800px);
            padding: 22px 0 34px;
            border-top: 1px solid var(--line);
            color: var(--muted);
            font-family: var(--font-mono);
            font-size: 0.78rem;
        }
        footer a { color: var(--ink); text-decoration: none; }
        footer a:hover { text-decoration: underline; text-underline-offset: 3px; }
        @media (max-width: 640px) {
            .container { padding-top: 44px; }
            form { flex-direction: column; }
            button { width: 100%; }
        }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="logo-container">
            <span class="logo" aria-hidden="true">BP</span>
        </div>
        <p class="brand">BunProxy</p>
        <h1>${bpT.h1}</h1>
        <p class="tagline">${bpEscapeHtml(bpTagline)}</p>
        <ul class="badges">${bpT.badges.map((b) => `<li>${bpEscapeHtml(b)}</li>`).join("")}</ul>

        <div class="search-box">
            <form action="${bpInterstitialSecs(env) ? "/go" : "/proxy"}" method="GET">
                <input type="url" name="targetUrl" placeholder="https://example.com" required autofocus>
                <button type="submit">${bpT.button}</button>
            </form>
            <p>${bpT.tip}</p>
            ${bpAdSlot(env, "MIRROR_AD_HTML")}${bpAdSlot(env, "OFFICIAL_AD_HTML")}
        </div>

        <section>
            <h2>${bpB.howH}</h2>
            <div class="steps">
${bpB.steps.map(([h, t], i) => `                <div class="step">
                    <span class="num">STEP ${i + 1}</span>
                    <h3>${bpEscapeHtml(h)}</h3>
                    <p>${bpEscapeHtml(t)}</p>
                </div>`).join("\n")}
            </div>
        </section>

        <section>
            <h2>${bpB.whyH}</h2>
            <div class="features">
${bpB.features.map(([h, t]) => `                <div class="feature-card">
                    <h3>${bpEscapeHtml(h)}</h3>
                    <p>${bpEscapeHtml(t)}</p>
                </div>`).join("\n")}
            </div>
        </section>

        <section>
            <h2>${bpT.faqH}</h2>
            <div class="faq">
${bpB.faq.map(([q, a]) => `                <details>
                    <summary>${bpEscapeHtml(q)}</summary>
                    <p>${bpEscapeHtml(a)}</p>
                </details>`).join("\n")}
            </div>
        </section>

        <div class="mirrors">
            <h2>${bpT.mirrorsH}</h2>
            <p>${bpB.mirrorsP}</p>
            <ul>
${bpMirrorListItems()}
            </ul>
            <p>${bpB.mirrorsMore[0]}<a href="${bpM.official}/mirrors">${bpB.mirrorsMore[1]}</a>${bpB.mirrorsMore[2]}<a href="https://github.com/souta-lab/bunproxy/blob/master/docs/MIRROR.md">${bpB.mirrorsMore[3]}</a>${bpB.mirrorsMore[4]}</p>
        </div>

        <div class="limitations">
            <p><strong>${bpB.status[0]}</strong> ${bpB.status[1]}<a href="https://github.com/souta-lab/bunproxy">souta-lab/bunproxy</a></p>
        </div>

        <footer>
            <p><a href="${bpM.official}/">BunProxy official</a> — © <a href="https://github.com/souta-lab" target="_blank">souta-lab</a> · <a href="https://github.com/souta-lab/bunproxy">BunProxy on GitHub</a> · <a href="${bpM.official}/mirrors">Mirrors</a></p>
            <p>${bpLangLinks(env, bpL)}</p>
            <p>${bpB.footerTools[0]}<a href="${bpToolsBase}/url-parser">${bpB.footerTools[1]}</a> · <a href="${bpToolsBase}/http-status">${bpB.footerTools[2]}</a> · <a href="${bpToolsBase}">${bpB.footerTools[3]}</a></p>
            ${bpM.name || bpM.owner ? `<p>${bpB.operated.replace("{name}", bpM.name ? ` (${bpEscapeHtml(bpM.name)})` : "").replace("{owner}", bpEscapeHtml(bpM.owner || "a community volunteer")).replace("{contact}", bpM.contact ? (bpB.abuse.includes("{contact}") ? bpB.abuse.replace("{contact}", bpEscapeHtml(bpM.contact)) : bpB.abuse + bpEscapeHtml(bpM.contact)) : "")}</p>` : ""}
        </footer>
      </div>
    </body>
    </html>`, {
    headers: { "Content-Type": "text/html; charset=UTF-8", "Cache-Control": "no-store" }
  });
}

__name(serveRoot, "serveRoot");
var index_default = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (/^\/(ja|es|pt|fr|de)$/.test(url.pathname)) return Response.redirect(url.origin + url.pathname + "/" + url.search, 301);
    // Root-target reload recovery (q-bunproxy-promo-0107): a
    // virtualized root page reloads as a bare GET "/"; recover it
    // only under bpRootReloadTarget's same-origin + bp_root marker
    // conditions, everything else gets the landing page.
    const bpRootTarget = url.pathname === "/" ? bpRootReloadTarget(req.method, req.url, req.headers) : "";
    if (!bpRootTarget && (url.pathname === "/" || /^\/(ja|es|pt|fr|de)\/$/.test(url.pathname))) {
      const res = serveRoot(env, url);
      if (url.pathname === "/" || /^\/(ja|es|pt|fr|de)\/$/.test(url.pathname)) {
        // The landing page was genuinely served: drop the root
        // marker (and the stale last-page cookie) so a later
        // landing reload is not recovered to the last root site.
        res.headers.append("Set-Cookie", "bp_root=; Path=/; Max-Age=0; SameSite=Lax");
        res.headers.append("Set-Cookie", "bp_page=; Path=/; Max-Age=0; SameSite=Lax");
      }
      return res;
    }
    if (url.pathname === "/go") return serveGo(env, url);
    if (url.pathname === "/mirrors") return serveMirrors(env, url);
    if (url.pathname === "/mirrors.json") return new Response(JSON.stringify({ official: bpOfficial(env), mirrors: bpPublicMirrors(), note: "Rotating daily subset of the listed pool; reserve mirrors are never published." }, null, 2), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" } });
    if (url.pathname === "/.well-known/bunproxy.json" || url.pathname === "/api/health") return bpHealth(env, url);
    const bpKeyRes = serveIndexNowKey(env, url);
    if (bpKeyRes) return bpKeyRes;
    if (url.pathname === "/robots.txt") return serveRobots(env, url);
    if (url.pathname === "/sitemap.xml") return serveSitemap(env, url);
    if (url.pathname === "/badge.svg") return serveBadge();
    if (url.pathname === "/favicon.svg") return serveFavicon(env, url);
    // Browsers request /favicon.ico on the proxy origin for proxied pages
    // whose icon links were dropped/rewritten; answer 204 instead of a
    // proxy-target 400 (measured 2026-12-10 q-bunproxy-promo-0029).
    if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
    // Bare tag-gateway collect on the proxy origin
    // (q-bunproxy-promo-0105): the zone's own GA tag injected into
    // proxied pages collects same-origin relative; the gateway
    // normally intercepts at the edge before this Worker, so
    // reaching here means no gateway -- answer 204 instead of
    // letting resolveTarget's Referer recovery forward the
    // operator's collect (tid included) to the target origin,
    // where it 404d. Explicit __proxy_target__ forms still
    // forward (a target's own first-party gateway).
    if (!url.searchParams.get(CONFIG.PARAM_TARGET) &&
        !url.searchParams.get(CONFIG.PARAM_FALLBACK) &&
        bpIsGatewayPath(url.pathname))
      return new Response(null, { status: 204 });
    if (url.pathname === CONFIG.PATH_SCRIPT) return serveOverride(req);
    let targetUrl = bpRootTarget || UrlManager.resolveTarget(url, req);
    // Top-level document = the only response allowed to name bp_page /
    // seed bp_base (q-bunproxy-promo-0055). Sec-Fetch-Dest is "iframe"
    // for subframes and "empty" for fetch/XHR HTML; absent headers
    // (non-browser clients) keep the legacy behaviour.
    const secDest = req.headers.get("Sec-Fetch-Dest");
    const isTopDoc = !secDest || secDest === "document";
    if (!targetUrl) {
      return new Response("Invalid or Missing Target URL", { status: 400 });
    }
    // Self-target guard (q-bunproxy-promo-0043): a target on one of
    // this Worker's own hosts (stale cached client script, mirror
    // domain script URL, hand-built link) must never be fetched
    // upstream -- the Worker fetching its own zone answers 522.
    // Serve own routes internally and unwrap nested /proxy targets.
    const SELF_HOSTS = new Set(["bunproxy.s0u7a.f5.si", "proxy.s0u7a.f5.si", "go.s0u7a.f5.si", "web.s0u7a.f5.si", "bunproxy.s0u7a.net", url.hostname]);
    for (let depth = 0; depth < 4; depth++) {
      let tu;
      try { tu = new URL(targetUrl); } catch { break; }
      if (!SELF_HOSTS.has(tu.hostname)) break;
      if (tu.pathname === CONFIG.PATH_SCRIPT) return serveOverride(req);
      if (tu.pathname === "/") {
        // Landing served through the SELF_HOSTS unwrap must clear
        // the root markers exactly like the direct landing branch;
        // otherwise a planted bp_root survives and every later
        // same-origin "/" navigation re-enters recovery
        // (pi review q-0107 P1, disposed q-0108).
        const res = serveRoot(env, url);
        res.headers.append("Set-Cookie", "bp_root=; Path=/; Max-Age=0; SameSite=Lax");
        res.headers.append("Set-Cookie", "bp_page=; Path=/; Max-Age=0; SameSite=Lax");
        return res;
      }
      if (tu.pathname === "/favicon.ico" || tu.pathname.startsWith("/cdn-cgi/"))
        return new Response(null, { status: 204 });
      const inner = tu.searchParams.get(CONFIG.PARAM_TARGET) || tu.searchParams.get(CONFIG.PARAM_FALLBACK);
      if ((tu.pathname === CONFIG.PATH_PROXY || tu.pathname.startsWith(CONFIG.PATH_PROXY + "/")) && inner) {
        targetUrl = inner;
        continue;
      }
      return new Response("Self-target URL is not proxied", { status: 400 });
    }
    try {
      if (SELF_HOSTS.has(new URL(targetUrl).hostname))
        return new Response("Self-target URL is not proxied", { status: 400 });
    } catch {}
    if (isBlockedTarget(targetUrl)) {
      return new Response("Blocked Target URL", { status: 403 });
    }
    // CF Web Analytics beacon (auto-injected by this zone's edge into
    // proxied pages, q-bunproxy-promo-0029) POSTs to /cdn-cgi/rum on the
    // page origin; client proxify remaps that to the target origin
    // (e.g. https://github.com/cdn-cgi/rum), which has no RUM endpoint
    // (direct GET 404 / POST 422 measured 2026-12-11 q-0039; direct
    // unproxied github.com sends no beacon at all). Analytics is
    // fire-and-forget: answer 204 instead of forwarding a guaranteed
    // 404. This does not restore RUM collection (the zone-root
    // /cdn-cgi/rum also 404s for this Workers zone); it removes the
    // spurious 404 from proxied pages.
    try { if (new URL(targetUrl).pathname === "/cdn-cgi/rum") return new Response(null, { status: 204 }); } catch {}
    if ((req.headers.get("Upgrade") || "").toLowerCase() === "websocket") {
      // Forward the upgrade upstream (client script rewrites WebSocket
      // URLs here with an https target). Keep Sec-WebSocket-Protocol for
      // subprotocol negotiation; drop the hop-by-hop handshake fields the
      // runtime regenerates.
      const headers = HeaderManager.prepareRequest(req.headers, targetUrl, req.url);
      headers.delete("sec-websocket-key");
      headers.delete("sec-websocket-version");
      headers.delete("sec-websocket-extensions");
      headers.set("Upgrade", "websocket");
      return fetch(targetUrl, { headers });
    }
    if (!(await proxyRateLimit(req, env))) {
      return new Response("Too Many Requests - please wait a minute and try again.", { status: 429, headers: { "Retry-After": "60" } });
    }
    // Root-resolved chunk redirect (q-bunproxy-promo-0049): webpack
    // chunks loaded via dynamic import() resolve against
    // import.meta.url (/proxy?__proxy_target__=...), landing on the
    // proxy root (/wp-runtime-<hash>.js) with no target param and no
    // bpv -- DOM hooks cannot intercept import(), so 45/110 GitHub
    // JS/CSS requests arrived unstamped and, conditional headers
    // being stripped, re-downloaded in full on every load
    // (private,no-cache). resolveTarget already recovered the real
    // target from Referer/bp_base; redirect to the stamped
    // explicit-target URL so the body caches immutable under a
    // bpv-versioned, target-specific key (the root URL alone would
    // also collide across sites). The redirect itself is no-store:
    // caching it would pin an old bpv Location whose immutable body
    // could then serve a stale rewrite after a deploy.
    if ((req.method === "GET" || req.method === "HEAD") &&
        !url.searchParams.get(CONFIG.PARAM_TARGET) &&
        !url.searchParams.get(CONFIG.PARAM_FALLBACK) &&
        !url.pathname.startsWith(CONFIG.PATH_PROXY) &&
        /\.(js|mjs|css)$/i.test(url.pathname)) {
      return new Response(null, { status: 302, headers: {
        Location: UrlManager.wrap(targetUrl),
        "Cache-Control": "no-store",
        Vary: "Referer, Cookie"
      }});
    }
    const upstreamReqInit = {
      method: req.method,
      headers: HeaderManager.prepareRequest(req.headers, targetUrl, req.url),
      redirect: "manual"
    };
    if (req.method !== "GET" && req.method !== "HEAD") {
      const bodyConf = await req.arrayBuffer();
      upstreamReqInit.body = bodyConf;
      if (upstreamReqInit.headers instanceof Headers) {
        upstreamReqInit.headers.set("Content-Length", String(bodyConf.byteLength));
      }
    }
    // unpkg edge cache (q-bunproxy-promo-0065): anycode.dev fires ~36
    // unpkg metadata fetches at startup; Azure Front Door throttles the
    // shared Worker egress with 403 text/html in windows longer than
    // the jittered retry below can span (measured 403x20 + refetch
    // 3/3 403, while a single curl answers 200). Cache successful
    // unpkg GETs at the edge so repeat loads/refetches never reach
    // upstream; only 200 non-HTML is stored, so a throttle page can
    // never poison the cache. Version-pinned paths are immutable in
    // practice (long TTL); ?meta / unversioned stay short.
    const unpkgCacheKey = (() => {
      try {
        const tu = new URL(targetUrl);
        if (req.method !== "GET" || !/(^|\.)(unpkg\.com|vscode-unpkg\.net)$/.test(tu.hostname)) return null;
        tu.searchParams.delete(CONFIG.PARAM_BPV);
        return new Request(tu.href);
      } catch { return null; }
    })();
    try {
      let res = unpkgCacheKey ? await caches.default.match(unpkgCacheKey).catch(() => null) : null;
      if (!res) res = await fetch(targetUrl, upstreamReqInit);
      // Sorry avoidance (q-bunproxy-promo-0018, measured 2026-12-10):
      // YouTube answers a probabilistic share of Worker-egress watch/m
      // requests with 302 -> google.com/sorry (baseline 2/6, browser-header
      // + consent-cookie enriched 3/6, m.youtube 2/6; embed 0/6). Headers
      // do not move the rate; it is egress-IP reputation, re-rolled per
      // fetch. So: on a sorry redirect for a YouTube GET, retry the same
      // target up to 3 more times (p(all sorry) ~ 0.4^4 ~= 3%), and if a
      // /watch?v=<id> still gets sorry, fall back to /embed/<id>, which
      // measured 6/6 200. The embed page is served under the watch URL;
      // its assets resolve against the embed target for rewriting.
      const isSorry = (r) => {
        if (r.status < 300 || r.status >= 400) return false;
        const loc = r.headers.get("Location") || "";
        return /^https?:\/\/([^/]+\.)?google\.com\/sorry(\/|\?|$)/.test(loc) || /^https?:\/\/([^/]+\.)?youtube\.com\/sorry(\/|\?|$)/.test(loc);
      };
      const targetHost = new URL(targetUrl).hostname;
      if (req.method === "GET" && /(^|\.)youtube(-nocookie)?\.com$/.test(targetHost) && isSorry(res)) {
        for (let attempt = 0; attempt < 3 && isSorry(res); attempt++) {
          res = await fetch(targetUrl, upstreamReqInit);
        }
        if (isSorry(res)) {
          const watch = new URL(targetUrl);
          const videoId = watch.pathname === "/watch" ? watch.searchParams.get("v") : null;
          if (videoId && /^[\w-]{6,20}$/.test(videoId)) {
            const embedUrl = `https://www.youtube.com/embed/${videoId}?autoplay=1`;
            const embedRes = await fetch(embedUrl, {
              method: "GET",
              headers: HeaderManager.prepareRequest(req.headers, embedUrl, req.url),
              redirect: "manual"
            });
          const embed52x = bpUpstream52xPage(req, embedRes, embedUrl);
          if (embed52x) return embed52x;
          if (!isSorry(embedRes)) return await ContentRewriter.transform(embedRes, embedUrl, url.searchParams.get(CONFIG.PARAM_BPV), isTopDoc, secDest);
          }
        }
      }
      // Same sorry re-roll for youtubei POSTs (q-bunproxy-promo-0026,
      // measured 2026-12-10): the embed player's /youtubei/v1/player
      // POST gets 403 + Google Sorry HTML from Worker egress IPs, which
      // left the player buffering forever. Body is an ArrayBuffer, so
      // the request replays cleanly; retry up to 4 more times.
      if (req.method === "POST" && /(^|\.)youtube(-nocookie)?\.com$/.test(targetHost) && new URL(targetUrl).pathname.startsWith("/youtubei/")) {
        for (let attempt = 0; attempt < 4 && res.status === 403 && (res.headers.get("Content-Type") || "").includes("text/html"); attempt++) {
          const peek = await res.clone().text().catch(() => "");
          if (!peek.includes("automated queries") && !peek.includes("<title>Sorry")) break;
          res = await fetch(targetUrl, upstreamReqInit);
        }
      }
      // Burst-throttle 403 retry (q-bunproxy-promo-0059): vscode.dev
      // fires ~32 extension-list fetches at startup; through the
      // Worker egress every one answered 403 text/html, while the
      // identical request seconds later (in-page refetch, curl, and
      // proxied curl) answered 200 -- upstream per-IP burst throttling
      // of the shared egress, not Origin/Referer (all header variants
      // measured 200 singly). One delayed retry for GET subresources
      // only; document navigations and real 403s keep their response
      // when the retry also fails.
      // Measured q-0061: a single 500ms retry still left 32/32 at
      // 403 (synchronized re-burst), while an in-page refetch after
      // load answered 200. Jittered escalating retries spread the
      // re-burst over ~7s worst case; real 403s keep their response
      // after the last attempt.
      for (let attempt = 0; attempt < 4 && req.method === "GET" && res.status === 403 &&
          (res.headers.get("Content-Type") || "").includes("text/html") &&
          !/^(document|iframe|frame)$/.test(req.headers.get("Sec-Fetch-Dest") || ""); attempt++) {
        try { if (res.body) await res.body.cancel(); } catch {}
        await new Promise(r => setTimeout(r, 600 * (attempt + 1) + Math.random() * 900));
        res = await fetch(targetUrl, upstreamReqInit);
      }
      if (unpkgCacheKey && res.status === 200 &&
          !(res.headers.get("Content-Type") || "").includes("text/html")) {
        try {
          const pinned = /@\d+\.\d+\.\d+/.test(new URL(targetUrl).pathname);
          const ttl = pinned ? 86400 : 300;
          const cacheHeaders = new Headers(res.headers);
          cacheHeaders.set("Cache-Control", `public, s-maxage=${ttl}`);
          cacheHeaders.delete("Set-Cookie");
          const toCache = new Response(res.clone().body, { status: 200, headers: cacheHeaders });
          if (ctx && ctx.waitUntil) ctx.waitUntil(caches.default.put(unpkgCacheKey, toCache).catch(() => {}));
        } catch {}
      }
      // Root-level asset re-resolution (q-bunproxy-promo-0042): a
      // single-segment asset target (github.com/fallback-*.webp,
      // github.com/34019.*.module.css, tile-gradient-*.webp,
      // mona-smile-*.glb) was resolved against the page origin by
      // server HTML rewriting or client proxify, but the file lives in
      // the bundle directory (github.githubassets.com/assets/); the
      // upstream 404s and, for module.css, the text/plain body then
      // trips strict MIME checking (32 CSP refusals in probe39).
      // On a GET/HEAD 404 for such a path only, retry once per
      // candidate directory: the Referer embedded target's directory
      // (importing module), then the bp_base cookie (seeded by HTML
      // and JS/CSS responses). A legitimate root asset answers 200
      // first and never reaches here; a legitimate 404 keeps its
      // original response when every retry also fails.
      // SPA-fallback asset recovery (q-bunproxy-promo-0059): a deep
      // .js/.css path on the page origin answered 200 text/html (the
      // SPA shell) instead of the asset -- vscode.dev/static/.../
      // layout.contribution.linux.js, whose real home is the CDN
      // origin in bp_base with the /static prefix dropped; upstream
      // relies on its service worker to paper over this, and the fake
      // SW cannot. Same candidate directories as the root-asset retry
      // below, joined with the full path and with the first segment
      // dropped; a candidate wins only on a non-HTML response.
      if ((req.method === "GET" || req.method === "HEAD") && res.status === 200 &&
          (res.headers.get("Content-Type") || "").includes("text/html") &&
          /^(script|style|worker|)$/.test(req.headers.get("Sec-Fetch-Dest") || "")) {
        try {
          const tu = new URL(targetUrl);
          if (/\.(css|js|mjs)$/i.test(tu.pathname) && tu.pathname.lastIndexOf("/") > 0) {
            const dirs = [];
            const bom2 = (req.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)bp_b_" + bpPathHash(tu.origin) + "=([^;]+)"));
            if (bom2) { try { dirs.push(bpDirFromBValue(bom2[1])); } catch {} }
            const bm2 = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_base=([^;]+)/);
            if (bm2) { try { dirs.push(decodeURIComponent(bm2[1])); } catch {} }
            for (const dir of bpAllBaseDirs(req.headers.get("Cookie") || ""))
              if (!dirs.includes(dir)) dirs.push(dir);
            const cands = [];
            for (const dir of dirs) {
              try {
                const origin = new URL(dir).origin;
                if (origin === tu.origin) continue;
                cands.push(origin + tu.pathname + tu.search);
                const dropped = tu.pathname.replace(/^\/[^/]+/, "");
                if (dropped && dropped !== tu.pathname) cands.push(origin + dropped + tu.search);
              } catch {}
            }
            for (const cand of cands) {
              if (cand === targetUrl || isBlockedTarget(cand)) continue;
              const retryRes = await fetch(cand, {
                method: req.method,
                headers: HeaderManager.prepareRequest(req.headers, cand, req.url),
                redirect: "manual"
              });
              const ct = (retryRes.headers.get("Content-Type") || "").toLowerCase();
              const spaExt = (tu.pathname.match(/\.(css|js|mjs)$/i) || [])[1].toLowerCase();
              if (bpRetryTypeOk(spaExt, retryRes.status, ct) && await bpRetryBodyOk(spaExt, retryRes, req.method, ct)) {
                try { if (res.body) await res.body.cancel(); } catch {}
                return await ContentRewriter.transform(bpAdoptRes(spaExt, retryRes, ct), cand, url.searchParams.get(CONFIG.PARAM_BPV), false, secDest);
              }
              try { if (retryRes.body) await retryRes.body.cancel(); } catch {}
            }
          }
        } catch {}
      }
      if ((req.method === "GET" || req.method === "HEAD") && res.status === 404) {
        try {
          const tu = new URL(targetUrl);
          // Root-level assets keep the q-0042 behaviour. Deep paths
          // join only with a hashed basename (q-bunproxy-promo-0060):
          // a webpack chunk resolved against the virtual page path
          // lands at github.com/souta-lab/<chunk>-<hash>.js, whose
          // real home is the bundle dir + basename. The hash guard
          // keeps a legitimate deep 404 (main.js) from probing --
          // and possibly adopting -- another site's same-named file.
          const assetMatch = /\/([^/]+)\.(css|js|mjs|wasm|json|map|webp|png|jpe?g|gif|svg|avif|ico|woff2?|ttf|otf|mp4|webm|mp3|wav|glb|gltf|md|markdown|txt|csv|tsv|yaml|yml|toml|xml|srt|vtt)$/i.exec(tu.pathname);
          const rootAsset = assetMatch && (tu.pathname.lastIndexOf("/") === 0 ||
            /[-.][0-9a-f]{8,}\./i.test(tu.pathname) || /\/[0-9a-f]{16,}\./i.test(tu.pathname))
            ? assetMatch : null;
          if (rootAsset) {
            const candDirs = [];
            let refTarget = "";
            try {
              const ref = new URL(req.headers.get("Referer") || "");
              refTarget = ref.searchParams.get(CONFIG.PARAM_TARGET) || ref.searchParams.get(CONFIG.PARAM_FALLBACK) || "";
              if (refTarget) {
                const d = new URL(".", refTarget).href;
                if (new URL(d).pathname !== "/") candDirs.push(d);
              }
            } catch {}
            const bom = (req.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)bp_b_" + bpPathHash(tu.origin) + "=([^;]+)"));
            if (bom) { try { candDirs.push(bpDirFromBValue(bom[1])); } catch {} }
            const bm = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_base=([^;]+)/);
            if (bm) { try { candDirs.push(decodeURIComponent(bm[1])); } catch {} }
            // S1 residual (q-0060): bp_page and bp_base both
            // overwritten by another tab sends the bare chunk to the
            // wrong dir; the right dir survives as some other
            // bp_b_* key. Probe them all (deduped, capped in the
            // helper) after the targeted candidates above.
            // Extra dirs only for hashed basenames: probing other
            // sites for a generic name (main.js) could adopt the
            // wrong site's file and execute it in this page.
            const hashedBase = /[-.][0-9a-f]{8,}\./i.test(tu.pathname) ||
              /\/[0-9a-f]{16,}\./i.test(tu.pathname);
            if (hashedBase)
              for (const dir of bpAllBaseDirs(req.headers.get("Cookie") || ""))
                if (!candDirs.includes(dir)) candDirs.push(dir);
            // Origin-root candidates (q-bunproxy-promo-0105): the
            // chunk may already be re-rooted under a poisoned
            // assetDir (united.com root chunks sent to
            // googletagmanager.com/gtag/ etc.), in which case the
            // target origin itself is wrong and the Referer
            // target's directory -- the page root -- was excluded
            // above, so the real home was never probed. Hashed
            // basenames are fingerprints: roots go first. Generic
            // names could collide with a different root file, so
            // roots go after the learned dirs. Adoption still
            // requires the type/body gates below.
            let bpPage = "";
            try {
              const pm = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)bp_page=([^;]+)/);
              if (pm) bpPage = decodeURIComponent(pm[1]);
            } catch {}
            const rootDirs = bpAssetRootDirs(refTarget, tu.origin, bpPage, hashedBase)
              .filter((d) => !candDirs.includes(d));
            if (hashedBase) candDirs.unshift(...rootDirs);
            else candDirs.push(...rootDirs);
            const baseName = tu.pathname.slice(tu.pathname.lastIndexOf("/") + 1);
            const walkExt = rootAsset[2].toLowerCase();
            // HEAD text rescue fetches GET so body sniff + canary can
            // judge (q-bunproxy-promo-0075); body is stripped after
            // transform, Content-Length stays the real length.
            const fetchMethod = req.method === "HEAD" && BP_TEXT_EXTS.has(walkExt) ? "GET" : req.method;
            let canaries = 0;
            for (const dir of candDirs.slice(0, 10)) {
              let cand;
              try { cand = new URL("./" + baseName + tu.search, dir).href; } catch { continue; }
              if (cand === targetUrl || isBlockedTarget(cand)) continue;
              const retryRes = await fetch(cand, {
                method: fetchMethod,
                headers: HeaderManager.prepareRequest(req.headers, cand, req.url),
                redirect: "manual"
              });
              const ct = (retryRes.headers.get("Content-Type") || "").toLowerCase();
              const ext = walkExt;
              const typeOk = bpRetryTypeOk(ext, retryRes.status, ct) && await bpRetryBodyOk(ext, retryRes, fetchMethod, ct);
              const canaryOk = !typeOk || (!BP_IMAGE_EXTS.has(ext) && !BP_TEXT_EXTS.has(ext)) || canaries >= 2 ||
                (canaries++, await bpCanaryOk(ext, dir, retryRes, req.headers, req.url, tu.search));
              if (typeOk && canaryOk) {
                const adopted = bpAdoptRes(ext, retryRes, ct);
                if (fetchMethod !== req.method) {
                  const out = await ContentRewriter.transform(adopted, cand, url.searchParams.get(CONFIG.PARAM_BPV), false, secDest);
                  const headers = new Headers(out.headers);
                  if (!headers.get("Content-Length") && retryRes.headers.get("Content-Length"))
                    headers.set("Content-Length", retryRes.headers.get("Content-Length"));
                  try { if (out.body) await out.body.cancel(); } catch {}
                  return new Response(null, { status: out.status, headers });
                }
                return await ContentRewriter.transform(adopted, cand, url.searchParams.get(CONFIG.PARAM_BPV), false, secDest);
              }
              try { if (retryRes.body) await retryRes.body.cancel(); } catch {}
            }
          }
        } catch {}
      }
      const page52x = bpUpstream52xPage(req, res, targetUrl);
      if (page52x) {
        try { if (res.body) await res.body.cancel(); } catch {}
        return page52x;
      }
      const deniedPage = await bpUpstreamDeniedPage(req, res, targetUrl);
      if (deniedPage) return deniedPage;
      // Awaited (q-bunproxy-promo-0095): an unawaited transform rejection
      // (upstream body abort inside rewriteHtml's arrayBuffer) escaped
      // this catch and surfaced as a Cloudflare 520 naming this zone.
      return await ContentRewriter.transform(res, targetUrl, url.searchParams.get(CONFIG.PARAM_BPV), isTopDoc, secDest);
    } catch (e) {
      return new Response(`Proxy Error: ${String(e)}`, { status: 502 });
    }
  }
};
export {
  index_default as default
};
