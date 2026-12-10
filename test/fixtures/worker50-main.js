// BunProxy q-bunproxy-promo-0050 fixture: classic dedicated worker realm probe.
// Loaded through the proxy; reports what its realm could reach.
const out = [];
const step = (name, fn) => { try { out.push(name + ":" + fn()); } catch (e) { out.push(name + ":err:" + String(e && e.message || e).slice(0, 90)); } };
step("relImport", () => { importScripts("./worker50-dep.js"); return self.__dep50 || "?"; });
step("absImport", () => { importScripts("https://cdn.jsdelivr.net/gh/souta-lab/bunproxy@master/test/fixtures/worker50-dep.js"); return "ok"; });
step("rootImport", () => { importScripts("/gh/souta-lab/bunproxy@master/test/fixtures/worker50-dep.js"); return "ok"; });
const jobs = [];
jobs.push(fetch("https://example.com/").then(r => out.push("fetchAbs:" + r.status)).catch(e => out.push("fetchAbs:err:" + String(e.message).slice(0, 60))));
jobs.push(fetch("./worker50-dep.js").then(r => out.push("fetchRel:" + r.status)).catch(e => out.push("fetchRel:err:" + String(e.message).slice(0, 60))));
jobs.push(new Promise(res => { try { const x = new XMLHttpRequest(); x.open("GET", "https://example.com/"); x.onload = () => { out.push("xhrAbs:" + x.status); res(); }; x.onerror = () => { out.push("xhrAbs:err"); res(); }; x.send(); } catch (e) { out.push("xhrAbs:throw"); res(); } }));
jobs.push(new Promise(res => { try { const w = new Worker("./worker50-nested.js"); const to = setTimeout(() => { out.push("nestedRel:timeout"); res(); }, 6000); w.onmessage = e => { clearTimeout(to); out.push("nestedRel:" + e.data); res(); }; w.onerror = e => { clearTimeout(to); out.push("nestedRel:err:" + String(e.message || "").slice(0, 60)); res(); }; } catch (e) { out.push("nestedRel:throw:" + String(e.message).slice(0, 60)); res(); } }));
jobs.push(new Promise(res => { try { const w = new Worker("https://cdn.jsdelivr.net/gh/souta-lab/bunproxy@master/test/fixtures/worker50-nested.js"); const to = setTimeout(() => { out.push("nestedAbs:timeout"); res(); }, 6000); w.onmessage = e => { clearTimeout(to); out.push("nestedAbs:" + e.data); res(); }; w.onerror = e => { clearTimeout(to); out.push("nestedAbs:err:" + String(e.message || "").slice(0, 60)); res(); }; } catch (e) { out.push("nestedAbs:throw:" + String(e.message).slice(0, 60)); res(); } }));
Promise.all(jobs).then(() => postMessage(out.join(" | ")));
