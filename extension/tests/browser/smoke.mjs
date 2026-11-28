// Browser smoke test: loads the extension into a real (headless) Chrome and checks it works.
//
//   npm run test:browser          (backend should be running on localhost:8000)
//
// Chrome no longer accepts --load-extension, so the extension is loaded through the
// DevTools protocol (Extensions.loadUnpacked), which Chrome allows only over a pipe
// with --enable-unsafe-extension-debugging. A temporary profile is used and deleted;
// the user's own Chrome profile is never touched. No dependencies.
//
// Set CHROME_PATH if Chrome is not in the default Windows/macOS/Linux location.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { summarize } from "../../src/lib/listing.js";

// Note: a "fresh" profile is not empty. Chrome adds default extensions, and other software on
// the computer (e.g. antivirus) can register extensions for every profile. Checks below must not
// assume that only the test fixture is installed.

const EXTENSION_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FIXTURE_DIR = join(EXTENSION_DIR, "tests", "fixtures", "unpacked-sample");
const BACKEND = "http://localhost:8000";
const DARK_READER = "eimadpbcbfnmbkopoojfekhnkhdbieeh"; // cheap to scan: already analysed by the backend

// The extension syncs the backend's watchlist to the (empty) test profile, so the
// real watchlist is saved before the test and put back afterwards.
async function saveWatchlist() {
  const res = await fetch(`${BACKEND}/api/watchlist`);
  return res.ok ? (await res.json()).map((e) => e.extension_id) : null;
}
async function restoreWatchlist(ids) {
  if (ids === null) return;
  await fetch(`${BACKEND}/api/watchlist`, {
    method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ extension_ids: ids }),
  });
  console.log(`(backend watchlist restored: ${ids.length} extension(s))`);
}
const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
].filter(Boolean);

/** Minimal DevTools-protocol client over Chrome's pipe (fd 3 = to Chrome, fd 4 = from Chrome). */
class Cdp {
  constructor(proc) {
    this.out = proc.stdio[3];
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = [];
    let buffer = "";
    proc.stdio[4].on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      let end;
      while ((end = buffer.indexOf("\0")) >= 0) {
        const msg = JSON.parse(buffer.slice(0, end));
        buffer = buffer.slice(end + 1);
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: ok, reject } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          msg.error ? reject(new Error(`${msg.error.message} ${msg.error.data ?? ""}`)) : ok(msg.result);
        } else {
          for (const fn of this.listeners) fn(msg);
        }
      }
    });
  }

  send(method, params = {}, sessionId) {
    const id = this.nextId++;
    this.out.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + "\0");
    return new Promise((ok, reject) => this.pending.set(id, { resolve: ok, reject }));
  }

  on(fn) { this.listeners.push(fn); }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, what, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err; // e.g. the page is still about:blank: try again
    }
    await sleep(200);
  }
  throw new Error(`timed out waiting for ${what}${lastError ? ` (last error: ${lastError.message})` : ""}`);
}

// Optional: SCREENSHOT_DIR=<folder> saves a PNG of each page (for checking the layout by eye).
async function snap(cdp, tab, name, width = 1100) {
  if (!process.env.SCREENSHOT_DIR) return;
  const height = await tab.evaluate("Math.min(document.documentElement.scrollHeight, 4000)");
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true }, tab.sessionId);
  mkdirSync(process.env.SCREENSHOT_DIR, { recursive: true });
  writeFileSync(join(process.env.SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, "base64"));
}

async function openPage(cdp, url) {
  const { targetId } = await cdp.send("Target.createTarget", { url });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Runtime.enable", {}, sessionId);
  const evaluate = async (expression) => {
    const res = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, sessionId);
    if (res.exceptionDetails) throw new Error(res.exceptionDetails.exception?.description ?? "evaluation failed");
    return res.result.value;
  };
  return { targetId, sessionId, evaluate };
}

async function main() {
  const chrome = CHROME_CANDIDATES.find((p) => existsSync(p));
  if (!chrome) throw new Error("Chrome not found; set CHROME_PATH");
  const savedWatchlist = await saveWatchlist().catch(() => null);
  const profile = mkdtempSync(join(tmpdir(), "extsentinel-test-"));
  const proc = spawn(chrome, [
    "--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
    `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "about:blank",
  ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });

  const cdp = new Cdp(proc);
  const errors = [];
  cdp.on((msg) => {
    if (msg.method === "Runtime.exceptionThrown") errors.push(msg.params.exceptionDetails.exception?.description);
    if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") {
      errors.push(msg.params.args.map((a) => a.value ?? a.description).join(" "));
    }
  });

  const results = [];
  let scanned = null; // Dark Reader's scan result, used by the later checks
  const check =(name, ok, detail = "") => {
    results.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  };

  try {
    const { id: fixtureId } = await cdp.send("Extensions.loadUnpacked", { path: FIXTURE_DIR });
    const { id } = await cdp.send("Extensions.loadUnpacked", { path: EXTENSION_DIR });
    check("extension loads into Chrome", Boolean(id), `id ${id}`);

    const worker = await waitFor(async () => {
      const { targetInfos } = await cdp.send("Target.getTargets");
      return targetInfos.find((t) => t.type === "service_worker" && t.url.startsWith(`chrome-extension://${id}/`));
    }, "the background service worker");
    check("background service worker starts", Boolean(worker), worker.url.split("/").slice(3).join("/"));

    for (const page of ["src/popup/popup.html", "src/dashboard/dashboard.html"]) {
      const tab = await openPage(cdp, `chrome-extension://${id}/${page}`);
      const status = await waitFor(async () => {
        const text = await tab.evaluate("document.getElementById('backend-status')?.textContent");
        return text && !text.startsWith("Checking") ? text : null;
      }, `backend status on ${page}`);
      check(`${page} shows backend status`, /Backend connected/.test(status), status);

      if (page.includes("popup")) {
        const count = await waitFor(() => tab.evaluate(
          "(t => t.startsWith('Reading') ? null : t)(document.getElementById('extension-count').textContent)"),
        "the extension count");
        check("popup counts installed extensions", /^\d+ extensions? installed, \d+ from the Web Store/.test(count), count);
      } else {
        const rows = await waitFor(() => tab.evaluate(`(() => {
          const rows = [...document.querySelectorAll('.ext-row')];
          return rows.length ? rows.map(r => ({ id: r.dataset.id, name: r.querySelector('.ext-name').textContent,
            bold: r.querySelector('b') !== null, tags: [...r.querySelectorAll('.tag')].map(t => t.textContent),
            note: r.querySelector('.ext-note')?.textContent ?? '' })) : null; })()`), "the extension list");
        const fixture = rows.find((r) => r.id === fixtureId);
        check("dashboard lists the other extensions, not ExtSentinel itself",
          Boolean(fixture) && !rows.some((r) => r.id === id), rows.map((r) => r.name).join(", "));
        check("an unpacked extension is labelled and explained", fixture.tags.includes("Unpacked")
          && /developer mode/.test(fixture.note), fixture.tags.join(","));
        check("HTML in an extension name is shown as text, not rendered",
          fixture.name.includes("<b>not bold</b>") && !fixture.bold, fixture.name);

        // A real background scan from inside the extension. requestScan queues it if an
        // automatic scan of the profile's other extensions is already running.
        await tab.evaluate(`import(chrome.runtime.getURL("src/lib/scans.js")).then(m => m.requestScan(["${DARK_READER}"]))`);
        const result = await waitFor(() => tab.evaluate(`chrome.storage.local.get("results")
          .then(r => r.results?.["${DARK_READER}"] ?? null)`), "the scan result", 240000);
        check("a background scan runs from the extension and stores the result",
          result.status === "done" && Number.isInteger(result.score),
          `score ${result.score} (${result.level}), version ${result.version}`);
        const alarmGone = await waitFor(() => tab.evaluate(`chrome.storage.local.get(["scan", "scanPending"])
          .then(s => s.scan.status === "done" && !s.scanPending && chrome.alarms.get("scan-poll").then(a => !a))`),
        "all scans to finish", 240000);
        check("the polling alarm is removed when the scan is done", alarmGone);

        // Show that result for an installed Web Store extension (the test profile has none, so fake the list).
        await tab.evaluate(`chrome.storage.local.set({ installed: { updatedAt: new Date().toISOString(), sync: { ok: true },
          extensions: [{ id: "${DARK_READER}", name: "Dark Reader", version: "${result.version}", enabled: true,
            source: "webstore", auditable: true, note: "", iconUrl: null }] } })`);
        const badge = await waitFor(() => tab.evaluate(
          `document.querySelector('[data-id="${DARK_READER}"] .badge')?.textContent ?? null`), "the score badge");
        check("the dashboard shows the score badge", badge === `${result.score} ${result.level[0].toUpperCase()}${result.level.slice(1)}`, badge);
        const reasons = await tab.evaluate(`[...document.querySelectorAll('[data-id="${DARK_READER}"] .reasons li')].map(li => li.textContent)`);
        check("the dashboard shows the top reasons", reasons.length > 0 && reasons.length <= 3, reasons[0]);

        // Filters: "Critical & high" hides a medium extension; search matches by name.
        const visible = (js) => tab.evaluate(`(async () => { ${js}; await new Promise(r => setTimeout(r, 50));
          return [...document.querySelectorAll('.ext-row')].map(r => r.dataset.id); })()`);
        const attention = await visible(`document.querySelector('[data-filter="attention"]').click()`);
        const all = await visible(`document.querySelector('[data-filter="all"]').click()`);
        const searched = await visible(`const s = document.getElementById('search'); s.value = 'dark';
          s.dispatchEvent(new Event('input'))`);
        check("filter and search change the list", (result.level === "medium" ? !attention.includes(DARK_READER) : true)
          && all.length === 1 && searched.length === 1 && searched[0] === DARK_READER,
          `attention ${attention.length}, all ${all.length}, search ${searched.join(",")}`);
        await visible(`const s = document.getElementById('search'); s.value = ''; s.dispatchEvent(new Event('input'))`);
        await snap(cdp, tab, "dashboard");
        scanned = result;
      }
      await cdp.send("Target.closeTarget", { targetId: tab.targetId });
    }
    // Popup summary: what it shows must match what is stored (computed with the same summarize()).
    const popup = await openPage(cdp, `chrome-extension://${id}/src/popup/popup.html`);
    await waitFor(() => popup.evaluate("!document.getElementById('extension-count').textContent.startsWith('Reading')"), "the popup");
    await sleep(1500); // let the popup's own refresh of the installed list settle
    const shown = await popup.evaluate(`({
      riskiest: [...document.querySelectorAll('#riskiest .ext-name')].map(n => n.textContent),
      counts: [...document.querySelectorAll('#level-counts li strong')].map(s => Number(s.textContent)) })`);
    const stored = await popup.evaluate("chrome.storage.local.get(['results', 'installed'])");
    const expected = summarize(stored.installed.extensions, stored.results ?? {});
    const expectedCounts = ["critical", "high", "medium", "low", "safe"].map((l) => expected.counts[l]);
    check("popup level counts and riskiest list match the stored results",
      JSON.stringify(shown.counts) === JSON.stringify(expectedCounts)
      && JSON.stringify(shown.riskiest) === JSON.stringify(expected.riskiest.map((r) => r.ext.name)),
      `counts ${shown.counts.join("/")}, riskiest ${shown.riskiest.join(", ") || "none"}`);
    await snap(cdp, popup, "popup", 360);
    await cdp.send("Target.closeTarget", { targetId: popup.targetId });

    // Report page for Dark Reader, from the real backend.
    const report = await openPage(cdp, `chrome-extension://${id}/src/report/report.html?id=${DARK_READER}`);
    await waitFor(() => report.evaluate("!document.getElementById('report').hidden"), "the report page", 180000);
    const page = await report.evaluate(`(() => ({
      name: document.querySelector('#overview h1').textContent,
      badge: document.querySelector('#overview .badge').textContent,
      breakdownRows: document.querySelectorAll('#why tbody tr').length,
      total: document.querySelector('#why tfoot').textContent,
      groups: [...document.querySelectorAll('#findings h3')].map(h => h.textContent),
      pre: [...document.querySelectorAll('#findings pre')].map(p => ({ text: p.textContent.length, children: p.children.length })),
      domains: [...document.querySelectorAll('#network tbody tr td:first-child code')].map(c => c.textContent),
      permissions: [...document.querySelectorAll('#permissions li')].map(li => li.textContent),
      links: document.querySelectorAll('#report a').length,
    }))()`);
    check("report shows name, score and breakdown", page.name === "Dark Reader" && page.badge.startsWith(String(scanned.score))
      && page.breakdownRows > 0 && page.total.includes(`score ${scanned.score}`), `${page.badge}, ${page.breakdownRows} rows, ${page.total}`);
    check("report groups findings and shows code evidence as plain text", page.groups.length > 0 && page.pre.length > 0
      && page.pre.every((p) => p.text > 0 && p.children === 0), `${page.groups.join(" | ")}; ${page.pre.length} snippets`);
    check("report lists domains and permissions", page.domains.includes("darkreader.org") && page.permissions.includes("storage"),
      page.domains.join(", "));
    check("no URL from the audited extension is a clickable link", page.links === 0, `${page.links} links`);
    const history = await waitFor(() => report.evaluate(`(t => t.startsWith('Checking') ? null : t)(document.getElementById('history').textContent)`), "history");
    check("report explains the version history", /Only one version|→/.test(history), history.slice(0, 80));
    await report.evaluate("document.querySelector('#findings details')?.setAttribute('open', '')");
    await snap(cdp, report, "report");
    await cdp.send("Target.closeTarget", { targetId: report.targetId });

    // Settings page: a non-local backend is refused, a local one is saved.
    const options = await openPage(cdp, `chrome-extension://${id}/src/options/options.html`);
    await waitFor(() => options.evaluate("document.getElementById('backend-url').value"), "the settings page");
    const submit = (value) => options.evaluate(`(async () => {
      document.getElementById('backend-url').value = ${JSON.stringify(value)};
      document.getElementById('settings-form').requestSubmit();
      await new Promise(r => setTimeout(r, 300));
      return document.getElementById('save-result').textContent; })()`);
    const refused = await submit("http://example.com:8000");
    const accepted = await submit("http://127.0.0.1:8000/");
    const savedUrl = await options.evaluate("chrome.storage.local.get('settings').then(s => s.settings.backendUrl)");
    check("settings refuse a backend off this computer and save a local one",
      /this computer/.test(refused) && accepted === "Saved." && savedUrl === "http://127.0.0.1:8000", `${refused} / ${accepted}`);
    const connection = await options.evaluate(`(async () => { document.getElementById('test-connection').click();
      for (let i = 0; i < 50; i++) { const t = document.getElementById('backend-result').textContent;
        if (t.startsWith('Connected') || (t && !t.startsWith('Connecting'))) return t; await new Promise(r => setTimeout(r, 100)); }
      return 'timeout'; })()`);
    check("Test connection reaches the backend at the saved address", connection.startsWith("Connected"), connection);
    await snap(cdp, options, "settings", 760);
    await cdp.send("Target.closeTarget", { targetId: options.targetId });

    // Alerts: notification, toolbar badge, dashboard list (alerts come from a fake backend answer here;
    // the backend side that creates real alerts is covered by the Python tests).
    const dash = await openPage(cdp, `chrome-extension://${id}/src/dashboard/dashboard.html`);
    await waitFor(() => dash.evaluate("document.querySelectorAll('.ext-row').length > 0"), "the dashboard");
    const alertFlow = await dash.evaluate(`(async () => {
      const sleep = (ms) => new Promise(r => setTimeout(r, ms));
      for (let i = 0; i < 50 && !(await chrome.storage.local.get('alerts')).alerts?.initialized; i++) await sleep(100);
      await chrome.storage.local.remove('alerts'); // start clean after the dashboard's own check
      const m = await import(chrome.runtime.getURL("src/lib/alerts.js"));
      const make = (id, at) => ({ alert_id: id, extension_id: "${DARK_READER}", created_at: at, name: "Dark Reader",
        kind: "update", level: "high", from_version: "4.9.135", to_version: "4.9.136",
        summary: ["Can now read and change your data on all websites", "<img src=x onerror=alert(1)> as text"] });
      const first = [make("t1", "2026-11-29T10:00:00Z")];
      await m.checkAlerts({ api: { getAlerts: async () => first }, settings: { notifications: true } });
      const before = Object.keys(await chrome.notifications.getAll());
      await m.checkAlerts({ api: { getAlerts: async () => [make("t2", "2026-11-29T11:00:00Z")] }, settings: { notifications: true } });
      await new Promise(r => setTimeout(r, 300));
      const notes = Object.keys(await chrome.notifications.getAll());
      const badge = await chrome.action.getBadgeText({});
      const items = [...document.querySelectorAll('#alert-list .alert')].map(a => a.dataset.alert);
      const injected = document.querySelectorAll('#alert-list img').length;
      document.getElementById('mark-all-read').click();
      await new Promise(r => setTimeout(r, 300));
      return { before, notes, badge, items, injected, badgeAfter: await chrome.action.getBadgeText({}),
        unreadAfter: document.querySelectorAll('#alert-list .alert').length,
        earlier: document.querySelectorAll('#earlier-list .alert').length };
    })()`);
    check("first alert check lists old alerts without notifying", alertFlow.before.length === 0, `${alertFlow.before.length} notifications`);
    check("a new alert shows a Chrome notification", alertFlow.notes.includes(`alert:${DARK_READER}:t2`), alertFlow.notes.join(","));
    check("the toolbar badge counts unread alerts", alertFlow.badge === "2", `badge "${alertFlow.badge}"`);
    check("the dashboard lists alerts, with their text shown as text", alertFlow.items.length === 2 && alertFlow.injected === 0,
      `${alertFlow.items.length} alerts, ${alertFlow.injected} injected elements`);
    check("Mark all as read clears the badge and moves alerts to Earlier", alertFlow.badgeAfter === ""
      && alertFlow.unreadAfter === 0 && alertFlow.earlier === 2, `badge "${alertFlow.badgeAfter}", earlier ${alertFlow.earlier}`);
    await cdp.send("Target.closeTarget", { targetId: dash.targetId });

    check("no script errors in the extension pages", errors.length === 0, errors.join(" | "));
  } finally {
    await restoreWatchlist(savedWatchlist).catch((err) => console.error("could not restore watchlist:", err.message));
    await cdp.send("Browser.close").catch(() => {});
    await new Promise((r) => proc.once("exit", r).once("error", r));
    await sleep(500);
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  const failed = results.filter((ok) => !ok).length;
  console.log(failed ? `\n${failed} check(s) failed` : "\nall browser checks passed");
  process.exitCode = failed ? 1 : 0;
}

main().catch((err) => {
  console.error("browser smoke test could not run:", err.message);
  process.exitCode = 1;
});
