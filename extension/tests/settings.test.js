import assert from "node:assert/strict";
import { test } from "node:test";

import { DEFAULT_SETTINGS, loadSettings, saveSettings, validateBackendUrl } from "../src/lib/settings.js";

test("local backend addresses are accepted and normalised", () => {
  assert.equal(validateBackendUrl(" http://localhost:8000/ "), "http://localhost:8000");
  assert.equal(validateBackendUrl("http://127.0.0.1:9123"), "http://127.0.0.1:9123");
  assert.equal(validateBackendUrl("http://localhost"), "http://localhost");
});

test("anything that would send the extension list off this computer is refused", () => {
  for (const bad of ["http://example.com:8000", "http://192.168.1.10:8000", "http://localhost.evil.com",
    "https://localhost:8000", "ftp://localhost", "localhost:8000", "", "http://user:pw@localhost:8000",
    "http://localhost:8000/api", "http://localhost:8000/?x=1"]) {
    assert.throws(() => validateBackendUrl(bad), Error, `accepted ${bad}`);
  }
});

test("settings merge with defaults and are validated on save", async () => {
  const data = {};
  const storage = { get: async (k) => ({ [k]: data[k] }), set: async (o) => Object.assign(data, o) };
  assert.deepEqual(await loadSettings(storage), DEFAULT_SETTINGS);
  const saved = await saveSettings({ backendUrl: "http://127.0.0.1:9000/", notifications: false }, storage);
  assert.deepEqual(saved, { backendUrl: "http://127.0.0.1:9000", notifications: false, autoScan: true });
  await assert.rejects(saveSettings({ backendUrl: "http://evil.com" }, storage));
  assert.equal((await loadSettings(storage)).backendUrl, "http://127.0.0.1:9000"); // a rejected save changes nothing
});

test("outside Chrome the defaults apply", async () => {
  assert.deepEqual(await loadSettings(null), DEFAULT_SETTINGS);
});
