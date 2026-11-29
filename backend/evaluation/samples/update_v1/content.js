// TEST SAMPLE (never run), version 1.0.0: saves the text you select as a note. Nothing leaves the browser.
document.addEventListener("mouseup", () => {
  const text = String(window.getSelection() || "").trim();
  if (text) chrome.storage.local.set({ lastNote: text.slice(0, 500) });
});
