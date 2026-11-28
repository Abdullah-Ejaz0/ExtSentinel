import assert from "node:assert/strict";
import { test } from "node:test";

import { alertTitle, checkAlerts, loadAlerts, markRead, parseNotificationId, notificationId } from "../src/lib/alerts.js";

const A = "a".repeat(32), B = "b".repeat(32);
const alert = (id, ext, created, over = {}) => ({
  alert_id: id, extension_id: ext, created_at: created, name: "Helper", kind: "update", level: "high",
  from_version: "1.0", to_version: "1.1", summary: ["Can now read and change your data on all websites"], ...over,
});

function fakes(serverAlerts = []) {
  const data = {};
  const storage = { get: async (k) => ({ [k]: data[k] }), set: async (o) => Object.assign(data, o) };
  const api = { calls: [], async getAlerts(since) { api.calls.push(since); return serverAlerts.filter((a) => !since || a.created_at > since); } };
  const notified = [];
  const badge = { text: "", setBadgeText: async ({ text }) => { badge.text = text; }, setBadgeBackgroundColor: async () => {} };
  return { deps: { api, storage, badge, notify: async (a) => notified.push(a.alert_id), settings: { notifications: true } },
    api, storage, notified, badge, serverAlerts };
}

test("the first check lists existing alerts without a burst of notifications", async () => {
  const f = fakes([alert("1", A, "2026-11-28T10:00:00Z"), alert("2", A, "2026-11-28T11:00:00Z")]);
  const fresh = await checkAlerts(f.deps);
  assert.equal(fresh.length, 2);
  assert.deepEqual(f.notified, []);
  assert.equal(f.badge.text, "2");
  const state = await loadAlerts(f.storage);
  assert.deepEqual(state.items.map((a) => a.alert_id), ["2", "1"]); // newest first
  assert.equal(state.lastSeen, "2026-11-28T11:00:00Z");
});

test("later checks ask only for newer alerts and notify each new one", async () => {
  const f = fakes([alert("1", A, "2026-11-28T10:00:00Z")]);
  await checkAlerts(f.deps);
  f.serverAlerts.push(alert("2", A, "2026-11-29T09:00:00Z"));
  const fresh = await checkAlerts(f.deps);
  assert.deepEqual(fresh.map((a) => a.alert_id), ["2"]);
  assert.deepEqual(f.notified, ["2"]);
  assert.deepEqual(f.api.calls, [null, "2026-11-28T10:00:00Z"]);
  assert.equal(f.badge.text, "2");
});

test("alerts about extensions that are not installed are ignored", async () => {
  const f = fakes([alert("1", A, "2026-11-28T10:00:00Z"), alert("2", B, "2026-11-28T10:00:01Z")]);
  await checkAlerts({ ...f.deps, installedIds: new Set([A]) });
  assert.deepEqual((await loadAlerts(f.storage)).items.map((a) => a.extension_id), [A]);
});

test("notifications can be switched off", async () => {
  const f = fakes([]);
  await checkAlerts(f.deps);
  f.serverAlerts.push(alert("9", A, "2026-11-29T09:00:00Z"));
  await checkAlerts({ ...f.deps, settings: { notifications: false } });
  assert.deepEqual(f.notified, []);
  assert.equal(f.badge.text, "1"); // still counted on the badge
});

test("marking alerts read updates the badge", async () => {
  const f = fakes([alert("1", A, "2026-11-28T10:00:00Z"), alert("2", A, "2026-11-28T11:00:00Z")]);
  await checkAlerts(f.deps);
  await markRead(["1"], f.deps);
  assert.equal(f.badge.text, "1");
  await markRead("all", f.deps);
  assert.equal(f.badge.text, "");
});

test("an alert fetched twice is stored once", async () => {
  const f = fakes([alert("1", A, "2026-11-28T10:00:00Z")]);
  await checkAlerts(f.deps);
  f.api.getAlerts = async () => [alert("1", A, "2026-11-28T10:00:00Z")]; // server ignores "since"
  await checkAlerts(f.deps);
  assert.equal((await loadAlerts(f.storage)).items.length, 1);
});

test("titles and notification IDs", () => {
  assert.equal(alertTitle(alert("1", A, "x", { name: "Helper" })), "Helper became riskier in version 1.1");
  assert.equal(alertTitle(alert("1", A, "x", { kind: "removed" })), "Helper was removed from the Chrome Web Store");
  assert.deepEqual(parseNotificationId(notificationId(alert("7", A, "x"))), { extensionId: A, alertId: "7" });
  assert.equal(parseNotificationId("something-else"), null);
});
