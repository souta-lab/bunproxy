// BunProxy q-bunproxy-promo-0050 fixture: module dedicated worker realm probe.
import { modDep50 } from "./worker50-mod-dep.js";
const out = ["staticImport:" + modDep50];
try { const m = await import("https://cdn.jsdelivr.net/gh/souta-lab/bunproxy@master/test/fixtures/worker50-mod-dep.js"); out.push("dynImportAbs:" + m.modDep50); }
catch (e) { out.push("dynImportAbs:err:" + String(e.message).slice(0, 90)); }
try { const m2 = await import("./worker50-mod-dep.js"); out.push("dynImportRel:" + m2.modDep50); }
catch (e) { out.push("dynImportRel:err:" + String(e.message).slice(0, 90)); }
try { const r = await fetch("https://example.com/"); out.push("fetchAbs:" + r.status); }
catch (e) { out.push("fetchAbs:err:" + String(e.message).slice(0, 60)); }
postMessage(out.join(" | "));
