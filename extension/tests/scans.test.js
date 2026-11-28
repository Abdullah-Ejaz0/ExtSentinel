// Scan state machine with a fake backend, storage and alarms.

import assert from "node:assert/strict";
import { test } from "node:test";

import { ApiError } from "../src/lib/api.js";
import { formatTime } from "../src/lib/format.js";
import { loadResults, loadScan, pollScan, POLL_ALARM, requestScan, scanMissing, startPending, startScan } from "../src/lib/scans.js";

const A = "a".repeat(32), B = "b".repeat(32);

function fakes() {
  const data = {};
  const storage = {
    get: async (k) => ({ [k]: data[k] }),
    set: async (o) => Object.assign(data, o),
    remove: async (keys) => { for (const k of [keys].flat()) delete data[k]; },
  };
  const alarms = { active: new Set(), create: async (n) => alarms.active.add(n), clear: async (n) => alarms.active.delete(n) };
  const jobs = {};
  const api = {
    started: [],
    async startScan(ids, force) {
      api.started.push({ ids, force });
      const job = { job_id: `j${api.started.length}`, created_at: "2026-11-29T10:00:00Z", status: "running",
        total: ids.length, finished: 0, items: ids.map((id) => ({ extension_id: id, status: "queued" })) };
      jobs[job.job_id] = job;
      return structuredClone(job);
    },
    async getScan(id) {
      if (api.failWith) throw api.failWith;
      if (!jobs[id]) throw new ApiError("unknown or expired scan job", { status: 404 });
      return structuredClone(jobs[id]);
    },
  };
  const finish = (jobId, id, fields) => {
    const job = jobs[jobId];
    Object.assign(job.items.find((i) => i.extension_id === id), { finished_at: "2026-11-29T10:01:00Z", ...fields });
    job.finished = job.items.filter((i) => ["done", "error"].includes(i.status)).length;
    job.status = job.finished === job.total ? "done" : "running";
  };
  return { deps: { api, storage, alarms }, api, alarms, jobs, finish, storage };
}

test("starting a scan stores it and sets the polling alarm", async () => {
  const f = fakes();
  const scan = await startScan([A, B], { ...f.deps, force: true });
  assert.deepEqual(f.api.started, [{ ids: [A, B], force: true }]);
  assert.deepEqual([scan.status, scan.total, scan.items[A]], ["running", 2, "queued"]);
  assert.ok(f.alarms.active.has(POLL_ALARM));
});

test("only one scan runs at a time; nothing to scan starts nothing", async () => {
  const f = fakes();
  await startScan([A], f.deps);
  const again = await startScan([B], f.deps);
  assert.equal(again.jobId, "j1");
  assert.equal(f.api.started.length, 1);
  assert.equal(await startScan([], fakes().deps), null);
});

test("polling stores each finished result and stops when the job is done", async () => {
  const f = fakes();
  await startScan([A, B], f.deps);
  f.finish("j1", A, { status: "done", score: 32, level: "medium", version: "4.9", name: "Dark", new_version: false,
    reasons: ["Sends page addresses"] });
  let scan = await pollScan(f.deps);
  assert.deepEqual([scan.status, scan.finished], ["running", 1]);
  assert.deepEqual((await loadResults(f.storage))[A], {
    status: "done", score: 32, level: "medium", reasons: ["Sends page addresses"], version: "4.9", name: "Dark", newVersion: false,
    alertId: undefined, scannedAt: "2026-11-29T10:01:00Z", error: null });

  f.finish("j1", B, { status: "error", error: "not available on the Chrome Web Store" });
  scan = await pollScan(f.deps);
  assert.equal(scan.status, "done");
  assert.ok(scan.finishedAt);
  assert.equal((await loadResults(f.storage))[B].error, "not available on the Chrome Web Store");
  assert.ok(!f.alarms.active.has(POLL_ALARM));
});

test("a failed re-scan keeps the previous score", async () => {
  const f = fakes();
  await startScan([A], f.deps);
  f.finish("j1", A, { status: "done", score: 15, level: "low", version: "1" });
  await pollScan(f.deps);
  await startScan([A], f.deps);
  f.finish("j2", A, { status: "error", error: "download failed" });
  await pollScan(f.deps);
  const result = (await loadResults(f.storage))[A];
  assert.deepEqual([result.status, result.score, result.error], ["done", 15, "download failed"]);
});

test("an offline backend keeps the scan running and records why", async () => {
  const f = fakes();
  await startScan([A], f.deps);
  f.api.failWith = new ApiError("The ExtSentinel backend is not reachable", { offline: true });
  const scan = await pollScan(f.deps);
  assert.deepEqual([scan.status, scan.lastError], ["running", "The ExtSentinel backend is not reachable"]);
  assert.ok(f.alarms.active.has(POLL_ALARM));
  f.api.failWith = null;
  assert.equal((await pollScan(f.deps)).lastError, null);
});

test("a job the backend forgot (restart) ends the scan with an explanation", async () => {
  const f = fakes();
  await startScan([A], f.deps);
  delete f.jobs.j1;
  const scan = await pollScan(f.deps);
  assert.equal(scan.status, "error");
  assert.match(scan.error, /backend restarted/);
  assert.ok(!f.alarms.active.has(POLL_ALARM));
  assert.equal((await startScan([A], f.deps)).jobId, "j2"); // a new scan can start
});

test("polling with no running scan only clears the alarm", async () => {
  const f = fakes();
  f.alarms.active.add(POLL_ALARM);
  assert.equal(await pollScan(f.deps), null);
  assert.ok(!f.alarms.active.has(POLL_ALARM));
});

test("scanMissing scans only auditable extensions without a result", async () => {
  const f = fakes();
  await f.storage.set({ results: { [A]: { status: "done", score: 1 } } });
  const exts = [{ id: A, auditable: true }, { id: B, auditable: true }, { id: "c".repeat(32), auditable: false }];
  await scanMissing(exts, f.deps);
  assert.deepEqual(f.api.started.map((s) => s.ids), [[B]]);
  const g = fakes();
  await g.storage.set({ results: { [A]: {}, [B]: {} } });
  assert.equal(await scanMissing(exts, g.deps), null);
  assert.equal(await loadScan(g.storage), null);
});

test("a scan requested while another runs waits and starts afterwards", async () => {
  const f = fakes();
  await startScan([A], f.deps);
  assert.equal(await requestScan([B], { ...f.deps, force: true }), null); // queued, not lost
  assert.equal(await startPending(f.deps), null); // still running: nothing starts yet
  f.finish("j1", A, { status: "done", score: 1, level: "safe" });
  await pollScan(f.deps);
  const next = await startPending(f.deps);
  assert.equal(next.jobId, "j2");
  assert.deepEqual(f.api.started[1], { ids: [B], force: true });
  assert.equal(await startPending(f.deps), null); // the queue is empty again
});

test("formatTime", () => {
  const now = Date.parse("2026-11-29T12:00:00Z");
  assert.equal(formatTime("2026-11-29T11:59:50Z", now), "just now");
  assert.equal(formatTime("2026-11-29T11:45:00Z", now), "15 min ago");
  assert.equal(formatTime("2026-11-29T09:00:00Z", now), "3 h ago");
  assert.equal(formatTime("nonsense", now), "");
});
