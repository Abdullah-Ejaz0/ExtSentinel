// Reads the installed extensions, stores them for the UI, and keeps the
// backend's watchlist equal to the auditable (Web Store) ones.
//
// Used by the background worker (on install/update/uninstall events) and by
// the dashboard (when it opens). Chrome APIs are passed in, so tests can use fakes.

import { syncWatchlist } from "./api.js";
import { listExtensions } from "./extensions.js";

export const INSTALLED_KEY = "installed";

/**
 * @returns {Promise<{updatedAt: string, extensions: object[], sync: {ok: boolean, at: string, error?: string}}>}
 */
export async function refreshInstalled({
  management = chrome.management,
  storage = chrome.storage.local,
  selfId = chrome.runtime.id,
  sync = syncWatchlist,
} = {}) {
  const extensions = listExtensions(await management.getAll(), selfId);
  const at = new Date().toISOString();
  let syncResult;
  try {
    await sync(extensions.filter((e) => e.auditable).map((e) => e.id));
    syncResult = { ok: true, at };
  } catch (err) {
    syncResult = { ok: false, at, error: err.message }; // retried on the next refresh
  }
  const record = { updatedAt: at, extensions, sync: syncResult };
  await storage.set({ [INSTALLED_KEY]: record });
  return record;
}

export async function loadInstalled(storage = chrome.storage.local) {
  return (await storage.get(INSTALLED_KEY))[INSTALLED_KEY] ?? null;
}
