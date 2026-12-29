/* VulnBeacon homepage live snapshot */
(function () {
  "use strict";
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function ago(iso) {
    var t = Date.parse(iso);
    if (!t) return "";
    var m = Math.max(0, Math.floor((Date.now() - t) / 60000));
    if (m < 1) return "just now";
    if (m < 60) return m + "m ago";
    var h = Math.floor(m / 60);
    if (h < 24) return h + "h ago";
    return Math.floor(h / 24) + "d ago";
  }
  fetch("data/alerts.json?t=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(function (data) {
      var alerts = data.alerts || [];
      var s = data.stats || {};
      document.getElementById("snapP1").textContent = s.p1 != null ? s.p1 : alerts.filter(function (a) { return a.level === 1; }).length;
      document.getElementById("snapP2").textContent = s.p2 != null ? s.p2 : alerts.filter(function (a) { return a.level === 2; }).length;
      document.getElementById("snapP3").textContent = s.p3 != null ? s.p3 : alerts.filter(function (a) { return a.level === 3; }).length;
      document.getElementById("snapUpdated").textContent = "Data last changed " + ago(data.generatedAt) + " · " + alerts.length + " alerts";
      var top = alerts.filter(function (a) { return a.level === 1; }).slice(0, 3);
      if (!top.length) top = alerts.slice(0, 3);
      var list = document.getElementById("snapList");
      if (!top.length) {
        list.innerHTML = '<div class="snap-empty">No qualifying alerts in the current 7-day window.</div>';
        return;
      }
      list.innerHTML = top.map(function (a) {
        var color = a.level === 1 ? "var(--p1)" : a.level === 2 ? "var(--p2)" : "var(--p3)";
        var tag = a.level === 1 ? "P1 · Exploited" : a.level === 2 ? "P2 · Critical" : "P3 · High risk";
        return '<a class="snap-item" style="--lc:' + color + '" href="dashboard.html?cve=' + encodeURIComponent(a.cve || a.id) + '">' +
          '<span class="cve">' + esc(a.cve || a.id) + " · " + esc(tag) + "</span>" +
          '<div class="t">' + esc(a.title) + "</div></a>";
      }).join("");
    })
    .catch(function (err) {
      document.getElementById("snapList").innerHTML = '<div class="snap-empty">Live snapshot is unavailable right now. Open the dashboard to retry.</div>';
      document.getElementById("snapUpdated").textContent = "Snapshot error: " + err.message;
    });
})();
