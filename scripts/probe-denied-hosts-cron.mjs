#!/usr/bin/env node
// Scheduled runner for scripts/probe-denied-hosts.mjs (q-bunproxy-
// promo-0091). The probe itself stays a pure measurement with exit
// codes 0 clean / 1 ALERT / 2 fault / 3 NOTICE; this wrapper owns
// the operational side:
//
//   node scripts/probe-denied-hosts-cron.mjs [--state PATH]
//       [--dormant-threshold N] [--no-notify] [-- <probe args...>]
//   node scripts/probe-denied-hosts-cron.mjs --input-json FILE
//       (replay a recorded --json probe output; for testing the
//        state/notify paths without touching production)
//
// - Runs the probe with --json and records state (default
//   ~/.local/state/bunproxy-probe/state.json, BP_PROBE_STATE
//   overrides): last run, per-registered-host DORMANT streak and
//   last-explained time, and a capped run history. One DORMANT run
//   cannot distinguish challenge disappearance from a non-challenge
//   draw (see probe header), so disappearance is judged from the
//   streak: a host at/over --dormant-threshold (default 3 daily
//   runs) notifies even when the probe exits 0.
// - Notifies lanechat (~/bin/lc msg <lane>, BP_PROBE_LC /
//   BP_PROBE_LANE override) on probe exit 1 (ALERT), 3 (NOTICE),
//   2 (probe fault -- a silently broken probe is worse than a
//   notice), and on a DORMANT streak crossing the threshold.
//   Clean runs stay silent.
// - Exit code is the probe's, except: notification failure on an
//   otherwise-clean run exits 2 so the scheduler sees it, and a
//   concurrent run (fresh lock file) exits 0 without probing.
//   A lock older than 30 min is treated as crashed and stolen.
//
// Daily scheduling lives outside the repo (Muse cron job
// bunproxy-denied-host-probe-daily runs this wrapper from a
// dedicated checkout); this file is the whole contract it calls.
import { execFile } from "node:child_process";
import { mkdir, readFile, rename, stat, unlink, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const argv = process.argv.slice(2);
const sep = argv.indexOf("--");
const own = sep >= 0 ? argv.slice(0, sep) : argv;
const probeArgs = sep >= 0 ? argv.slice(sep + 1) : [];
const opt = (name, dflt) => {
  const i = own.indexOf(name);
  return i >= 0 && own[i + 1] ? own[i + 1] : dflt;
};
const STATE = opt("--state", process.env.BP_PROBE_STATE ||
  join(homedir(), ".local/state/bunproxy-probe/state.json"));
const THRESHOLD = Math.max(1, Number(opt("--dormant-threshold", "3")) || 3);
const NOTIFY = !own.includes("--no-notify");
const INPUT_JSON = opt("--input-json", "");
const LC = process.env.BP_PROBE_LC || join(homedir(), "bin/lc");
const LANE = process.env.BP_PROBE_LANE || "bunproxy-probe-cron";
const HISTORY_CAP = 90;
const LOCK_STALE_MS = 30 * 60 * 1000;

const run = (cmd, args, timeoutMs = 600_000) => new Promise((resolve) => {
  execFile(cmd, args, { maxBuffer: 16 * 1024 * 1024, timeout: timeoutMs },
    (err, stdout, stderr) => resolve({
      code: err && typeof err.code === "number" ? err.code : err ? 2 : 0,
      stdout: stdout || "", stderr: stderr || "",
      spawnError: err && typeof err.code !== "number" ? String(err.message) : "",
    }));
});

// --- lock (one probe at a time; daily cadence makes this cheap) ---
await mkdir(dirname(STATE), { recursive: true });
const lockPath = STATE + ".lock";
try {
  await writeFile(lockPath, String(process.pid), { flag: "wx" });
} catch {
  const st = await stat(lockPath).catch(() => null);
  if (st && Date.now() - st.mtimeMs < LOCK_STALE_MS) {
    console.log("probe already running (lock " + lockPath + "); skipping");
    process.exit(0);
  }
  await writeFile(lockPath, String(process.pid)); // steal stale lock
}
const unlock = () => unlink(lockPath).catch(() => {});

try {
  // --- obtain probe result ---
  let probe, probeExit;
  if (INPUT_JSON) {
    probe = JSON.parse(await readFile(INPUT_JSON, "utf8"));
    probeExit = Number(probe.exit) || 0;
  } else {
    const probeScript = join(dirname(fileURLToPath(import.meta.url)),
      "probe-denied-hosts.mjs");
    const r = await run(process.execPath,
      [probeScript, "--json", ...probeArgs]);
    probeExit = r.code;
    try { probe = JSON.parse(r.stdout); } catch {
      probe = null;
      console.error("probe produced no JSON (exit " + r.code + "): " +
        (r.spawnError || r.stderr || r.stdout).slice(0, 500));
      probeExit = 2; // node crash exits 1: never read that as ALERT
    }
  }

  // --- update state / DORMANT streaks ---
  let state = { version: 1, hosts: {}, history: [] };
  let stateCorrupt = false;
  try {
    const prev = JSON.parse(await readFile(STATE, "utf8"));
    if (prev && prev.version === 1) state = prev;
    else throw new Error("bad state shape");
  } catch (err) {
    if (err && err.code !== "ENOENT") {
      // Never silently reset DORMANT streaks: quarantine and notify.
      stateCorrupt = true;
      await rename(STATE, STATE + ".corrupt-" + Date.now()).catch(() => {});
    }
  }
  const at = (probe && probe.at) || new Date().toISOString();
  const dormantNow = [], streakAlerts = [];
  // Streaks move only on a valid run: probe fault, a host whose axis
  // drew only NETWORK rounds, or a rerun <6h after the last recorded
  // run (manual reruns must not inflate the streak; --force overrides)
  // all freeze the counters.
  const recentRerun = !own.includes("--force") && state.lastRun &&
    Date.now() - Date.parse(state.lastRun.at) < 6 * 3600 * 1000;
  if (probe && Array.isArray(probe.results)) {
    const seen = new Set();
    for (const e of probe.results) {
      if (e.kind !== "registered" || seen.has(e.target)) continue;
      seen.add(e.target);
      const h = state.hosts[e.target] ||
        { dormantStreak: 0, lastExplainedAt: null, lastVerdict: null };
      const axisEntries = probe.results.filter((x) =>
        x.kind === "registered" && x.target === e.target);
      const valid = probeExit !== 2 && !recentRerun && axisEntries.every(
        (x) => x.rounds.some((r) => r.cls !== "NETWORK"));
      const explained = valid && probe.results.some((x) =>
        x.kind === "registered" && x.target === e.target &&
        x.rounds.some((r) => r.cls === "EXPLAINED"));
      if (explained) {
        h.dormantStreak = 0;
        h.lastExplainedAt = at;
      } else if (valid && e.verdict === "DORMANT") {
        h.dormantStreak = (h.dormantStreak || 0) + 1;
        dormantNow.push(e.target);
        if (h.dormantStreak >= THRESHOLD)
          streakAlerts.push(e.target + " DORMANT x" + h.dormantStreak);
      }
      // ALERT without EXPLAINED: streak unchanged (broken, not dormant).
      h.lastVerdict = e.verdict;
      state.hosts[e.target] = h;
    }
  }
  state.lastRun = { at, exit: probeExit,
    alerts: probe?.alerts ?? null, notices: probe?.notices ?? null,
    faults: probe?.faults ?? null, dormant: dormantNow };
  state.history = [...(state.history || []), state.lastRun]
    .slice(-HISTORY_CAP);
  const tmp = STATE + ".tmp-" + process.pid;
  await writeFile(tmp, JSON.stringify(state, null, 2) + "\n");
  await rename(tmp, STATE);

  console.log("probe exit=" + probeExit +
    " alerts=" + state.lastRun.alerts +
    " notices=" + state.lastRun.notices +
    " faults=" + state.lastRun.faults +
    " dormant=[" + dormantNow.join(", ") + "]" +
    " state=" + STATE);

  // --- notify ---
  const label = probeExit === 1 ? "ALERT" : probeExit === 3 ? "NOTICE"
    : probeExit === 2 ? "FAULT" : streakAlerts.length ? "DORMANT"
    : stateCorrupt ? "FAULT" : "";
  let exit = probeExit;
  if (label && NOTIFY) {
    const lines = ["[bunproxy-probe " + label + "] denied-host probe exit=" +
      probeExit + " at " + at +
      " (alerts=" + state.lastRun.alerts + " notices=" +
      state.lastRun.notices + " faults=" + state.lastRun.faults + ")"];
    if (probe && Array.isArray(probe.results)) {
      const seen = new Set();
      for (const e of probe.results) {
        if (!["ALERT", "NOTICE", "FAULT"].includes(e.verdict)) continue;
        const key = e.kind + " " + e.target;
        if (e.kind === "registered" && seen.has(key)) continue;
        seen.add(key);
        lines.push("- " + e.verdict + " " + e.kind + " " + e.ua + " " +
          e.target + " " +
          e.rounds.map((r) => r.cls + "(" + r.status + ")").join(" "));
      }
    } else lines.push("- probe output unparseable; see scheduler log");
    if (stateCorrupt)
      lines.push("- state file was corrupt; quarantined as " +
        STATE + ".corrupt-* and streaks restarted");
    for (const s of streakAlerts)
      lines.push("- " + s + " (threshold " + THRESHOLD +
        "; disappearance needs a direct-connection check, not just draws)");
    const r = await run(LC, ["msg", LANE, lines.join("\n")], 60_000);
    if (r.code !== 0 || r.spawnError) {
      console.error("lanechat notify failed: " +
        (r.spawnError || r.stderr || r.stdout).slice(0, 500));
      if (!exit) exit = 2;
    } else console.log("notified lanechat lane=" + LANE + " label=" + label);
  }
  await unlock();
  process.exit(exit);
} catch (err) {
  await unlock();
  console.error("wrapper fault: " + (err && err.stack || err));
  process.exit(2);
}
