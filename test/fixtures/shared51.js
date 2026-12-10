// BunProxy q-bunproxy-promo-0051 fixture: SharedWorker realm probe.
// Loaded through the proxy; reports what its realm could reach.
const out = [];
const step = (name, fn) => { try { out.push(name + ":" + fn()); } catch (e) { out.push(name + ":err:" + String(e && e.message || e).slice(0, 90)); } };
step("relImport", () => { importScripts("./worker50-dep.js"); return self.__dep50 || "?"; });
step("absImport", () => { importScripts("https://cdn.jsdelivr.net/gh/souta-lab/bunproxy@master/test/fixtures/worker50-dep.js"); return "ok"; });
step("rootImport", () => { importScripts("/gh/souta-lab/bunproxy@master/test/fixtures/worker50-dep.js"); return "ok"; });
let conns = 0;
const jobs = [];
jobs.push(fetch("https://example.com/").then(r => out.push("fetchAbs:" + r.status)).catch(e => out.push("fetchAbs:err:" + String(e.message).slice(0, 60))));
jobs.push(fetch("./worker50-dep.js").then(r => out.push("fetchRel:" + r.status)).catch(e => out.push("fetchRel:err:" + String(e.message).slice(0, 60))));
const ready = Promise.all(jobs);
self.onconnect = (e) => {
  conns++;
  const n = conns;
  const port = e.ports[0];
  port.onmessage = () => { ready.then(() => port.postMessage("conn" + n + " " + out.join(" | "))); };
  port.start();
};
