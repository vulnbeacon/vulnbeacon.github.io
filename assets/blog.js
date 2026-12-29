/* VulnBeacon blog list: news, CVE deep dives and daily briefs. Each card opens its own post page. */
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

  function typeOf(p) {
    return p && (p.type === "news" || p.type === "cve") ? p.type : "brief";
  }

  var TYPE_LABEL = { news: "News", cve: "CVE deep dive", brief: "Daily brief" };

  function typePill(p) {
    var t = typeOf(p);
    return '<span class="type-pill t-' + t + '">' + esc(TYPE_LABEL[t]) + "</span>";
  }

  function summaryOf(p) {
    return p.summary || (p.overview && p.overview[0]) || "";
  }

  function cardHtml(p, withType) {
    var t = typeOf(p);
    return '<a class="brief-card' + (withType ? " post-card" : "") + '"' +
      (withType ? ' data-type="' + t + '"' : "") +
      ' href="post?id=' + encodeURIComponent(p.id) + '">' +
      '<span class="card-top">' + typePill(p) + '<span class="date">' + esc(fmtDate(p.date)) + "</span></span>" +
      "<h3>" + esc(p.title) + "</h3>" +
      "<p>" + esc(summaryOf(p)) + "</p>" +
      '<span class="more">Read full article →</span>' +
      "</a>";
  }

  function render(data) {
    var posts = (data && data.posts) || [];
    var latest = document.getElementById("latestBriefs");
    if (latest) {
      latest.innerHTML = posts.length
        ? posts.slice(0, 3).map(function (p) { return cardHtml(p, false); }).join("")
        : '<p class="brief-empty">No posts yet. The first posts will appear after the next data update.</p>';
    }

    var all = document.getElementById("blogList");
    if (!all) return;
    var filters = document.getElementById("blogFilters");
    all.innerHTML = posts.length
      ? posts.map(function (p) { return cardHtml(p, true); }).join("")
      : '<p class="brief-empty">No posts yet. The first posts will appear after the next data update.</p>';

    function applyFilter(type) {
      if (filters) {
        var btns = filters.querySelectorAll("button[data-filter]");
        for (var i = 0; i < btns.length; i++) {
          btns[i].classList.toggle("active", btns[i].getAttribute("data-filter") === type);
        }
      }
      var cards = all.querySelectorAll("[data-type]");
      for (var j = 0; j < cards.length; j++) {
        cards[j].hidden = !(type === "all" || cards[j].getAttribute("data-type") === type);
      }
    }

    if (filters) {
      var counts = { all: posts.length, news: 0, cve: 0, brief: 0 };
      posts.forEach(function (p) { counts[typeOf(p)]++; });
      var defs = [["all", "All"], ["news", "News"], ["cve", "CVE deep dives"], ["brief", "Daily briefs"]];
      filters.innerHTML = defs.map(function (d) {
        return '<button type="button" class="chip' + (d[0] === "all" ? " active" : "") +
          '" data-filter="' + d[0] + '">' + d[1] + " (" + counts[d[0]] + ")</button>";
      }).join("");
      filters.addEventListener("click", function (e) {
        var btn = e.target.closest("button[data-filter]");
        if (btn) applyFilter(btn.getAttribute("data-filter"));
      });
    }
  }

  var box = document.getElementById("latestBriefs") || document.getElementById("blogList");
  if (!box) return;
  fetch("data/blog.json?t=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(render)
    .catch(function (err) {
      box.innerHTML = '<p class="brief-empty">Posts are unavailable right now (' + esc(err.message) + "). Open the dashboard to see the live feed.</p>";
    });
})();
