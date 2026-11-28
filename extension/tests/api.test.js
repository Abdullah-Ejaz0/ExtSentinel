// The API client, with fetch replaced by fakes (no backend needed).

import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { ApiError, health, request } from "../src/lib/api.js";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function respond(status, body) {
  globalThis.fetch = async (url, init) => {
    respond.last = { url, init };
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
  };
}

test("health() calls the risk health route and returns its JSON", async () => {
  respond(200, { status: "ok", riskintel_version: "0.2.1" });
  const info = await health({ baseUrl: "http://localhost:8000" });
  assert.equal(info.riskintel_version, "0.2.1");
  assert.equal(respond.last.url, "http://localhost:8000/api/risk/health");
});

test("a JSON body is sent with the right header", async () => {
  respond(202, { job_id: "x" });
  await request("/api/scans", { method: "POST", body: { extension_ids: ["a"] } });
  assert.equal(respond.last.init.method, "POST");
  assert.equal(respond.last.init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(respond.last.init.body), { extension_ids: ["a"] });
});

test("the backend's error detail becomes the error message", async () => {
  respond(404, { detail: "only one version has been audited" });
  await assert.rejects(request("/api/extensions/x/diff"), (err) =>
    err instanceof ApiError && err.status === 404 && err.message === "only one version has been audited" && !err.offline);
});

test("an error without detail still has a readable message", async () => {
  respond(500);
  await assert.rejects(request("/x"), { message: "HTTP 500" });
});

test("an unreachable backend is reported as offline", async () => {
  globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
  await assert.rejects(request("/x"), (err) => err.offline && /not reachable/.test(err.message));
});

test("a backend that does not answer in time is aborted", async () => {
  globalThis.fetch = (url, { signal }) => new Promise((_, reject) => {
    signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
  });
  await assert.rejects(request("/x", { timeoutMs: 20 }), (err) => err.offline && /in time/.test(err.message));
});

test("204 No Content returns null", async () => {
  respond(204);
  assert.equal(await request("/api/watchlist/x", { method: "DELETE" }), null);
});
