// GitHub Pages only serves static files, so this page feeds the real dashboard
// (ui/app.js) a snapshot saved from the running system instead of the live API.
"use strict";
(() => {
  const saved = fetch("pages/snapshot.json").then((r) => r.json());
  const realFetch = window.fetch.bind(window);

  window.fetch = async (url, options) => {
    if (!String(url).startsWith("/api/snapshot")) return realFetch(url, options);
    const snap = structuredClone(await saved);
    const q = new URLSearchParams(String(url).split("?")[1]);
    for (const key of ["project", "package"]) {
      const want = q.get(key);
      if (!want) continue;
      snap.findings = snap.findings.filter((f) => f[key] === want);
      if (key === "project") snap.alerts = snap.alerts.filter((a) => a.project === want);
    }
    const status = q.get("status");
    if (status) snap.findings = snap.findings.filter((f) => f.status === status || (status === "yanked" && f.yanked) || (status === "not_found" && f.pypi_status === "not_found"));
    if (!q.get("history")) snap.alerts = snap.alerts.filter((a) => !a.acknowledged_at);
    return new Response(JSON.stringify(snap), { headers: { "Content-Type": "application/json" } });
  };

  // There is no server behind this page: never claim to be live.
  window.WebSocket = class { send() {} close() {} };
  document.getElementById("live-text").textContent = "saved snapshot (not live)";
  saved.then((s) => {
    document.getElementById("snapshot-time").textContent = new Date(s.generated_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  });
})();
