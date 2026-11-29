// TEST SAMPLE (never run), version 1.1.0: unchanged note taking (the bad part is in background.js).
document.addEventListener("mouseup", () => {
  const text = String(window.getSelection() || "").trim();
  if (text) chrome.storage.local.set({ lastNote: text.slice(0, 500) });
});
