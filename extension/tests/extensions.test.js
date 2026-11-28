import assert from "node:assert/strict";
import { test } from "node:test";

import { classify, listExtensions, sourceOf, WEBSTORE_UPDATE_URL } from "../src/lib/extensions.js";

const info = (over = {}) => ({
  id: "a".repeat(32), name: "Helper", version: "1.0", enabled: true, type: "extension",
  installType: "normal", updateUrl: WEBSTORE_UPDATE_URL, icons: [], ...over,
});

test("Web Store installs are auditable, including ones installed by policy", () => {
  assert.equal(sourceOf(info()), "webstore");
  assert.equal(sourceOf(info({ installType: "admin" })), "webstore");
  assert.equal(sourceOf(info({ updateUrl: undefined })), "webstore"); // normal install without updateUrl
  assert.equal(classify(info()).auditable, true);
});

test("unpacked and other-source extensions are not auditable and say why", () => {
  const unpacked = classify(info({ installType: "development", updateUrl: undefined }));
  const other = classify(info({ installType: "sideload", updateUrl: "https://example.org/updates.xml" }));
  assert.deepEqual([unpacked.source, unpacked.auditable], ["unpacked", false]);
  assert.deepEqual([other.source, other.auditable], ["other", false]);
  assert.match(unpacked.note, /developer mode/);
  assert.match(other.note, /outside the Chrome Web Store/);
  assert.equal(sourceOf(info({ installType: "admin", updateUrl: "https://corp.example/u.xml" })), "other");
});

test("themes, apps and ExtSentinel itself are left out; the rest is sorted by name", () => {
  const list = listExtensions([
    info({ id: "z".repeat(32), name: "zebra" }),
    info({ id: "t".repeat(32), name: "Dark theme", type: "theme" }),
    info({ id: "s".repeat(32), name: "ExtSentinel" }),
    info({ id: "b".repeat(32), name: "Alpha", enabled: false }),
  ], "s".repeat(32));
  assert.deepEqual(list.map((e) => e.name), ["Alpha", "zebra"]);
  assert.equal(list[0].enabled, false);
});

test("the icon closest to 32px (or the largest) is chosen", () => {
  const icons = [{ size: 16, url: "i16" }, { size: 48, url: "i48" }, { size: 128, url: "i128" }];
  assert.equal(classify(info({ icons })).iconUrl, "i48");
  assert.equal(classify(info({ icons: [{ size: 16, url: "i16" }] })).iconUrl, "i16");
  assert.equal(classify(info({ icons: undefined })).iconUrl, null);
});
