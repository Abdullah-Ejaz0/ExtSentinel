// TEST SAMPLE: harmless control. Counts open tabs; nothing leaves the browser.
chrome.tabs.query({}, (tabs) => {
  document.getElementById("count").textContent = `${tabs.length} tabs open`;
  chrome.storage.local.set({ lastCount: tabs.length });
});
