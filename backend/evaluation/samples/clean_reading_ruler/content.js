// TEST SAMPLE: harmless control. A highlight bar that follows the mouse; nothing leaves the browser.
const bar = document.createElement("div");
bar.className = "reading-ruler";
document.documentElement.appendChild(bar);
document.addEventListener("mousemove", (e) => { bar.style.top = `${e.clientY - 14}px`; });
chrome.storage.local.get("enabled", ({ enabled }) => { bar.hidden = enabled === false; });
