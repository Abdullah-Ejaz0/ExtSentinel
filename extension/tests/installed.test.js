// refreshInstalled() with fake chrome.management / chrome.storage and a fake backend.

import assert from "node:assert/strict";
import { test } from "node:test";

import { WEBSTORE_UPDATE_URL } from "../src/lib/extensions.js";
import { INSTALLED_KEY, loadInstalled, refreshInstalled } from "../src/lib/installed.js";

function fakeStorage() {
  const data = {};
  return { data, get: async (key) => ({ [key]: data[key] }), set: async (obj) => Object.assign(data, obj) };
}

const installed = [
  { id: "a".repeat(32), name: "Store one", version: "1", enabled: true, type: "extension", installType: "normal", updateUrl: WEBSTORE_UPDATE_URL },
  { id: "b".repeat(32), name: "My dev build", version: "0.1", enabled: true, type: "extension", installType: "development" },
  { id: "s".repeat(32), name: "ExtSentinel", version: "0.1.0", enabled: true, type: "extension", installType: "development" },
];
const management = { getAll: async () => installed };

test("stores the list and syncs only Web Store IDs to the backend", async () => {
  const storage = fakeStorage();
  const synced = [];
  const record = await refreshInstalled({ management, storage, selfId: "s".repeat(32), sync: async (ids) => synced.push(ids) });
  assert.deepEqual(synced, [["a".repeat(32)]]);
  assert.deepEqual(record.extensions.map((e) => e.name), ["My dev build", "Store one"]);
  assert.equal(record.sync.ok, true);
  assert.deepEqual(await loadInstalled(storage), storage.data[INSTALLED_KEY]);
});

test("an offline backend does not lose the list; the failure is recorded for the UI", async () => {
  const storage = fakeStorage();
  const record = await refreshInstalled({
    management, storage, selfId: "s".repeat(32),
    sync: async () => { throw new Error("The ExtSentinel backend is not reachable"); },
  });
  assert.equal(record.extensions.length, 2);
  assert.deepEqual([record.sync.ok, record.sync.error], [false, "The ExtSentinel backend is not reachable"]);
});

test("nothing stored yet reads as null", async () => {
  assert.equal(await loadInstalled(fakeStorage()), null);
});
