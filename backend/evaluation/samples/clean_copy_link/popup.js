// TEST SAMPLE: harmless control. Copies the current tab's address to the clipboard.
document.getElementById("copy").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  await navigator.clipboard.writeText(tab.url);
  window.close();
});
