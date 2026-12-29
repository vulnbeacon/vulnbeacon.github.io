/* VulnBeacon auto-generated threat briefs: renders the homepage list and the blog page. */
(function () {
  "use strict";

  var ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return ESC_MAP[c]; });
  }

  function fmtDate(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return "";
    return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }

  function pct(v) {
    return (Number(v || 0) * 100).toFixed(1) + "%";
  }

  function alertHref(a) {
    return "dashboard.html?cve=" + encodeURIComponent(a.cve || a.id || "");
  }

  function rowHtml(a, extra) {
    var bits = [];
    if (a.score > 0) bits.push("CVSS " + Number(a.score).toFixed(1));
    if (a.epss > 0) bits.push("EPSS " + pct(a.epss));
    if (extra) bits.push(extra);
    return '<a class="brief-row" href="' + alertHref(a) + '">' +
      '<span class="cve">' + esc(a.cve || a.id) + "</span>" +
      '<span class="t">' + esc(a.title) + "</span>" +
      (bits.length ? '<span class="m">' + esc(bits.join(" · ")) + "</span>" : "") +
      "</a>";
  }

  function statHtml(label, value) {
    return '<div class="brief-stat"><b>' + esc(value) + "</b><span>" + esc(label) + "</span></div>";
  }

  function postHtml(p) {
    var s = p.stats || {};
    var out = '<article class="brief-post" id="' + esc(p.id) + '">' +
      '<div class="date">' + esc(fmtDate(p.date)) + " · Auto-generated</div>" +
      "<h2>" + esc(p.title) + "</h2>" +
      '<p class="summary">' + esc(p.summary) + "</p>" +
      '<div class="brief-stats">' +
        statHtml("P1 exploited", s.p1 != null ? s.p1 : "–") +
        statHtml("P2 critical", s.p2 != null ? s.p2 : "–") +
        statHtml("P3 high risk", s.p3 != null ? s.p3 : "–") +
        statHtml("New in KEV (7d)", s.kevThisWeek != null ? s.kevThisWeek : "–") +
      "</div>";

    if ((p.exploited || []).length) {
      out += "<h3>Actively exploited (P1)</h3><div class=\"brief-rows\">" +
        p.exploited.map(function (a) { return rowHtml(a, a.ransomware ? "Ransomware use" : "CISA KEV"); }).join("") +
        "</div>";
    }
    if ((p.critical || []).length) {
      out += "<h3>Critical with the highest exploitation chance (P2)</h3><div class=\"brief-rows\">" +
        p.critical.map(function (a) { return rowHtml(a); }).join("") +
        "</div>";
    }
    if ((p.ransomware || []).length) {
      out += "<h3>Linked to ransomware</h3><div class=\"brief-rows\">" +
        p.ransomware.map(function (a) { return rowHtml(a, "Ransomware use"); }).join("") +
        "</div>";
    }
    if (p.note) out += '<p class="note">' + esc(p.note) + "</p>";
    return out + "</article>";
  }

  function cardHtml(p) {
    return '<a class="brief-card" href="blog.html#' + esc(p.id) + '">' +
      '<span class="date">' + esc(fmtDate(p.date)) + "</span>" +
      "<h3>" + esc(p.title) + "</h3>" +
      "<p>" + esc(p.summary) + "</p>" +
      '<span class="more">Read the brief →</span>' +
      "</a>";
  }

  function render(data) {
    var posts = (data && data.posts) || [];
    var latest = document.getElementById("latestBriefs");
    if (latest) {
      latest.innerHTML = posts.length
        ? posts.slice(0, 3).map(cardHtml).join("")
        : '<p class="brief-empty">No threat briefs yet. The first brief will appear after the next data update.</p>';
    }
    var all = document.getElementById("blogList");
    if (all) {
      all.innerHTML = posts.length
        ? posts.map(postHtml).join("")
        : '<p class="brief-empty">No threat briefs yet. The first brief will appear after the next data update.</p>';
    }
    if (window.location.hash) {
      var target = document.getElementById(window.location.hash.slice(1));
      if (target) target.scrollIntoView();
    }
  }

  var box = document.getElementById("latestBriefs") || document.getElementById("blogList");
  if (!box) return;
  fetch("data/blog.json?t=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(render)
    .catch(function (err) {
      box.innerHTML = '<p class="brief-empty">Threat briefs are unavailable right now (' + esc(err.message) + "). Open the dashboard to see the live feed.</p>";
    });
})();
