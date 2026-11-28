// Turns Chrome's list of installed items into the list ExtSentinel audits.
// Pure functions (no chrome.* calls), so they are unit-tested in Node.

export const WEBSTORE_UPDATE_URL = "https://clients2.google.com/service/update2/crx";

export const SOURCE_NOTES = {
  webstore: "",
  unpacked: "Loaded unpacked in developer mode. It is not on the Chrome Web Store, so it cannot be fetched for auditing.",
  other: "Installed from outside the Chrome Web Store, so it cannot be fetched for auditing.",
};

/** Where an extension came from: webstore | unpacked | other. */
export function sourceOf(info) {
  if (info.installType === "development") return "unpacked";
  if (info.updateUrl === WEBSTORE_UPDATE_URL) return "webstore";
  // Chrome only allows normal installs from the Web Store; some builds omit updateUrl for them.
  if (info.installType === "normal" && !info.updateUrl) return "webstore";
  return "other";
}

/** The fields the UI needs, from one chrome.management.ExtensionInfo. */
export function classify(info) {
  const source = sourceOf(info);
  return {
    id: info.id,
    name: info.name,
    version: info.version,
    enabled: Boolean(info.enabled),
    installType: info.installType,
    source,
    auditable: source === "webstore",
    note: SOURCE_NOTES[source],
    iconUrl: pickIcon(info.icons),
  };
}

/** Installed extensions to show (no themes or apps, not ExtSentinel itself), sorted by name. */
export function listExtensions(infos, selfId) {
  return infos
    .filter((info) => info.type === "extension" && info.id !== selfId)
    .map(classify)
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

function pickIcon(icons = [], wanted = 32) {
  if (!icons.length) return null;
  const sorted = [...icons].sort((a, b) => a.size - b.size);
  return (sorted.find((i) => i.size >= wanted) ?? sorted[sorted.length - 1]).url;
}
