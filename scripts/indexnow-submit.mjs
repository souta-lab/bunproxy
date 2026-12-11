#!/usr/bin/env node
// Submit the official sitemap URLs to IndexNow (Bing/Yandex/Seznam/
// Naver share submissions; Google does not participate).
//
// Only URLs from the official host's sitemap.xml are ever sent, so
// proxied paths and unpublished reserve mirrors can never leak into
// a submission. The key is public by design: the Worker serves it at
// /<key>.txt on the official host as ownership proof.
//
// Usage: node scripts/indexnow-submit.mjs [--dry-run]
// Env overrides (for a mirror operator submitting their own host):
//   INDEXNOW_HOST, INDEXNOW_KEY
const HOST = process.env.INDEXNOW_HOST || "bunproxy.s0u7a.f5.si";
const KEY = process.env.INDEXNOW_KEY || "0c0a5c14d28ed49265af2b5e4476c515";
const dryRun = process.argv.includes("--dry-run");

const sitemapUrl = `https://${HOST}/sitemap.xml`;
const res = await fetch(sitemapUrl);
if (!res.ok) {
  console.error(`sitemap fetch failed: ${res.status} ${sitemapUrl}`);
  process.exit(1);
}
const xml = await res.text();
const urls = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1].trim());
if (urls.length === 0) {
  console.error("sitemap contains no URLs");
  process.exit(1);
}
for (const u of urls) {
  const parsed = new URL(u);
  if (parsed.hostname !== HOST || parsed.pathname.startsWith("/proxy")) {
    console.error(`refusing to submit non-official or proxied URL: ${u}`);
    process.exit(1);
  }
}

const payload = {
  host: HOST,
  key: KEY,
  keyLocation: `https://${HOST}/${KEY}.txt`,
  urlList: urls,
};
console.log(`IndexNow: ${urls.length} URL(s) for ${HOST}`);
for (const u of urls) console.log(`  ${u}`);
if (dryRun) {
  console.log("dry run, not submitted");
  process.exit(0);
}

const submit = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "Content-Type": "application/json; charset=utf-8" },
  body: JSON.stringify(payload),
});
const body = await submit.text();
console.log(`IndexNow response: HTTP ${submit.status}${body ? " " + body.slice(0, 200) : ""}`);
// 200 = accepted, 202 = accepted, key validation pending.
if (submit.status !== 200 && submit.status !== 202) process.exit(1);
