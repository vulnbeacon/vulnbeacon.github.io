/* VulnBeacon status page logic */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function setOverall(kind, text) {
    $("overallPill").className = "pill " + (kind === "ok" ? "ok" : kind === "warn" ? "warn" : "p1");
    $("overallPill").textContent = kind === "ok" ? "Operational" : kind === "warn" ? "Degraded" : "Unavailable";
    $("overallPill").style.marginRight = "8px";
    $("overallPill").style.verticalAlign = "middle";
    $("overallText").textContent = text;
    $("statOverall").innerHTML = kind === "ok" ? '<span class="pill ok">OK</span>' :
      kind === "warn" ? '<span class="pill warn">Degraded</span>' : '<span class="pill p1">Down</span>';
  }

  // Browser capability rows
  var notifySupported = "Notification" in window;
  $("rowNotifySupport").textContent = notifySupported ? "Supported" : "Not supported";
  $("rowNotifyPerm").textContent = notifySupported ? Notification.permission : "n/a";
  $("rowSw").textContent = "serviceWorker" in navigator ? "Supported" : "Not supported";
  var on = false;
  try { on = localStorage.getItem("vb_notify_on") === "1" && notifySupported && Notification.permission === "granted"; } catch (_) {}
  $("rowNotifyOn").textContent = on ? "Yes" : "No";

  fetch("data/alerts.json?t=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(function (data) {
      var alerts = data.alerts || [];
      var stats = data.stats || {};
      var errors = data.errors || [];
      var gen = data.generatedAt || "";
      var t = Date.parse(gen);
      var ageMin = t ? Math.max(0, Math.floor((Date.now() - t) / 60000)) : null;
      var ageText = ageMin == null ? "unknown" :
        ageMin < 1 ? "just now" :
        ageMin < 60 ? ageMin + " min" :
        ageMin < 1440 ? Math.floor(ageMin / 60) + " h " + (ageMin % 60) + " min" :
        Math.floor(ageMin / 1440) + " days";

      $("statAge").textContent = ageText;
      $("statAlerts").textContent = alerts.length;
      $("statWarnings").textContent = errors.length;
      $("rowGenerated").textContent = t ? new Date(t).toISOString().replace("T", " ").slice(0, 19) : "unknown";
      $("rowGeneratedLocal").textContent = t ? new Date(t).toLocaleString() : "unknown";
      $("rowWindow").textContent = (data.days || 7) + " days";
      $("rowP1").textContent = stats.p1 != null ? stats.p1 : alerts.filter(function (a) { return a.level === 1; }).length;
      $("rowP2").textContent = stats.p2 != null ? stats.p2 : alerts.filter(function (a) { return a.level === 2; }).length;
      $("rowP3").textContent = stats.p3 != null ? stats.p3 : alerts.filter(function (a) { return a.level === 3; }).length;
      $("rowKevWeek").textContent = stats.kevThisWeek != null ? stats.kevThisWeek : "–";
      $("rowKevTotal").textContent = stats.kevTotal != null ? Number(stats.kevTotal).toLocaleString() : "–";

      var counts = {};
      alerts.forEach(function (a) { counts[a.source] = (counts[a.source] || 0) + 1; });
      var srcNames = Object.keys(counts).sort();
      $("sourceRows").innerHTML = srcNames.length ? srcNames.map(function (s) {
        return "<tr><td>" + esc(s) + "</td><td>" + counts[s] + "</td></tr>";
      }).join("") : "<tr><td colspan='2'>No alerts in the current window</td></tr>";

      if (errors.length) {
        $("warningBox").style.display = "block";
        $("warningBox").innerHTML = "<b>Last build warnings:</b><ul style='margin:8px 0 0;padding-left:18px'>" +
          errors.map(function (e) { return "<li>" + esc(e) + "</li>"; }).join("") + "</ul>";
      }

      if (errors.length || ageMin == null || ageMin > 1440) {
        setOverall("warn",
          errors.length ? "Some sources need attention: the last build completed, but one or more sources returned a warning. Data from the other sources is still current." :
          ageMin == null ? "The change time is missing from the data file. Please check the workflow." :
          "No content change for more than 24 hours. The scheduled build may be paused, or the feeds may simply have no new qualifying CVEs.");
      } else {
        setOverall("ok",
          "All data feeds look healthy. The latest data file loaded, the last build reported no source warnings, and the content changed recently.");
      }
    })
    .catch(function (err) {
      $("statAge").textContent = "–";
      $("statAlerts").textContent = "–";
      $("statWarnings").textContent = "–";
      $("rowGenerated").textContent = "unavailable";
      $("rowGeneratedLocal").textContent = "unavailable";
      setOverall("down", "The browser could not read data/alerts.json (" + err.message + "). Check your connection, then try the dashboard.");
    });
})();
