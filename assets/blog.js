/* VulnBeacon blog: security news, CVE deep dives and daily briefs. */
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

  function typeOf(p) {
    return p && (p.type === "news" || p.type === "cve") ? p.type : "brief";
  }

  var TYPE_LABEL = { news: "News", cve: "CVE deep dive", brief: "Daily brief" };

  function typePill(p) {
    var t = typeOf(p);
    return '<span class="type-pill t-' + t + '">' + esc(TYPE_LABEL[t]) + "</span>";
  }

  function alertHref(a) {
    return "dashboard?cve=" + encodeURIComponent(a.cve || a.id || "");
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

  function postTop(p, extra) {
    return '<div class="post-top">' + typePill(p) +
      (p.cve ? '<span class="cve-id">' + esc(p.cve) + "</span>" : "") +
      '<span class="date">' + esc(fmtDate(p.date)) + "</span>" +
      (extra || "") + "</div>";
  }

  function linksHtml(list) {
    var items = (list || []).filter(function (l) { return l && l.url; });
    if (!items.length) return "";
    return '<div class="links">' + items.map(function (l) {
      return '<a href="' + esc(l.url) + '" target="_blank" rel="noopener noreferrer">' +
        esc(l.label || "Source") + " ↗</a>";
    }).join("") + "</div>";
  }

  function cveChips(cves, cveIds) {
    if (!cves || !cves.length) return "";
    return '<div class="cve-chips">' + cves.map(function (c) {
      var key = "cve-" + String(c).toLowerCase();
      var href = cveIds && cveIds[key] ? "#" + key : alertHref({ cve: c });
      return '<a class="cve-chip" href="' + esc(href) + '">' + esc(c) + "</a>";
    }).join("") + "</div>";
  }

  function newsHtml(p, cveIds) {
    return '<article class="brief-post post-news" id="' + esc(p.id) + '" data-type="news">' +
      postTop(p, '<span class="post-src">' + esc(p.source || "") + "</span>") +
      "<h2>" + esc(p.title) + "</h2>" +
      '<p class="summary">' + esc(p.summary) + "</p>" +
      cveChips(p.cves, cveIds) +
      linksHtml([{ label: "Read full story at " + (p.source || "source"), url: p.sourceUrl }]) +
      (p.note ? '<p class="note">' + esc(p.note) + "</p>" : "") +
      "</article>";
  }

  function cveHtml(p) {
    var out = '<article class="brief-post post-cve" id="' + esc(p.id) + '" data-type="cve">' +
      postTop(p, p.origin ? '<span class="post-src">First seen on ' + esc(p.origin) + "</span>" : "") +
      "<h2>" + esc(p.title || p.cve) + "</h2>" +
      '<div class="brief-stats">' +
        statHtml("CVSS score", p.score ? Number(p.score).toFixed(1) : "–") +
        statHtml("EPSS (30 days)", p.epss ? pct(p.epss) : "–") +
        statHtml("CISA KEV", p.kev ? "Yes" : "No") +
        statHtml("Ransomware use", p.ransomware ? "Yes" : "No") +
      "</div>";
    if ((p.overview || []).length) {
      out += "<h3>Overview</h3>";
      p.overview.forEach(function (para) {
        out += '<p class="summary">' + esc(para) + "</p>";
      });
    }
    if ((p.products || []).length) {
      out += '<h3>Affected products</h3><ul class="post-list">' +
        p.products.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>";
    }
    if (p.action) {
      out += '<h3>What to do</h3><div class="callout">' + esc(p.action) + "</div>";
    }
    if ((p.timeline || []).length) {
      out += '<h3>Timeline</h3><ul class="post-list">' + p.timeline.map(function (t) {
        return "<li>" + esc(fmtDate(t.date)) + " — " + esc(t.label) + "</li>";
      }).join("") + "</ul>";
    }
    if ((p.sources || []).length) {
      out += "<h3>Sources</h3>" + linksHtml(p.sources);
    }
    if ((p.coverage || []).length) {
      out += '<h3>Related coverage</h3><div class="brief-rows">' + p.coverage.map(function (c) {
        return '<a class="brief-row" href="' + esc(c.sourceUrl) + '" target="_blank" rel="noopener noreferrer">' +
          '<span class="cve">' + esc(c.source || "News") + "</span>" +
          '<span class="t">' + esc(c.title) + "</span>" +
          '<span class="m">' + esc(fmtDate(c.date)) + "</span></a>";
      }).join("") + "</div>";
    }
    if (p.note) out += '<p class="note">' + esc(p.note) + "</p>";
    return out + "</article>";
  }

  function briefHtml(p) {
    var s = p.stats || {};
    var out = '<article class="brief-post" id="' + esc(p.id) + '" data-type="brief">' +
      postTop(p) +
      "<h2>" + esc(p.title) + "</h2>" +
      '<p class="summary">' + esc(p.summary) + "</p>" +
      '<div class="brief-stats">' +
        statHtml("P1 exploited", s.p1 != null ? s.p1 : "–") +
        statHtml("P2 critical", s.p2 != null ? s.p2 : "–") +
        statHtml("P3 high risk", s.p3 != null ? s.p3 : "–") +
        statHtml("New in KEV (7d)", s.kevThisWeek != null ? s.kevThisWeek : "–") +
      "</div>";
    if ((p.exploited || []).length) {
      out += '<h3>Actively exploited (P1)</h3><div class="brief-rows">' +
        p.exploited.map(function (a) { return rowHtml(a, a.ransomware ? "Ransomware use" : "CISA KEV"); }).join("") +
        "</div>";
    }
    if ((p.critical || []).length) {
      out += '<h3>Critical with the highest exploitation chance (P2)</h3><div class="brief-rows">' +
        p.critical.map(function (a) { return rowHtml(a); }).join("") +
        "</div>";
    }
    if ((p.ransomware || []).length) {
      out += '<h3>Linked to ransomware</h3><div class="brief-rows">' +
        p.ransomware.map(function (a) { return rowHtml(a, "Ransomware use"); }).join("") +
        "</div>";
    }
    if (p.note) out += '<p class="note">' + esc(p.note) + "</p>";
    return out + "</article>";
  }

  function postHtml(p, cveIds) {
    var t = typeOf(p);
    if (t === "news") return newsHtml(p, cveIds);
    if (t === "cve") return cveHtml(p);
    return briefHtml(p);
  }

  function cardHtml(p) {
    var summary = p.summary || (p.overview && p.overview[0]) || "";
    return '<a class="brief-card" href="blog#' + esc(p.id) + '">' +
      '<span class="card-top">' + typePill(p) + '<span class="date">' + esc(fmtDate(p.date)) + "</span></span>" +
      "<h3>" + esc(p.title) + "</h3>" +
      "<p>" + esc(summary) + "</p>" +
      '<span class="more">Read more →</span>' +
      "</a>";
  }

  function render(data) {
    var posts = (data && data.posts) || [];
    var cveIds = {};
    posts.forEach(function (p) { if (typeOf(p) === "cve") cveIds[p.id] = true; });

    var latest = document.getElementById("latestBriefs");
    if (latest) {
      latest.innerHTML = posts.length
        ? posts.slice(0, 3).map(cardHtml).join("")
        : '<p class="brief-empty">No posts yet. The first posts will appear after the next data update.</p>';
    }

    var all = document.getElementById("blogList");
    if (!all) return;
    var filters = document.getElementById("blogFilters");
    all.innerHTML = posts.length
      ? posts.map(function (p) { return postHtml(p, cveIds); }).join("")
      : '<p class="brief-empty">No posts yet. The first posts will appear after the next data update.</p>';

    function applyFilter(type) {
      if (filters) {
        var btns = filters.querySelectorAll("button[data-filter]");
        for (var i = 0; i < btns.length; i++) {
          btns[i].classList.toggle("active", btns[i].getAttribute("data-filter") === type);
        }
      }
      var arts = all.querySelectorAll("article[data-type]");
      for (var j = 0; j < arts.length; j++) {
        arts[j].hidden = !(type === "all" || arts[j].getAttribute("data-type") === type);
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

    if (window.location.hash) {
      var target = document.getElementById(window.location.hash.slice(1));
      if (target) {
        if (target.getAttribute("data-type")) applyFilter("all");
        target.scrollIntoView();
      }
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
