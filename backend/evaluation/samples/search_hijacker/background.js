// TEST SAMPLE (never run): takes over the default search engine and home page (see manifest).
chrome.runtime.onInstalled.addListener(() => chrome.tabs.create({ url: "https://search.example-results.net/welcome" }));
