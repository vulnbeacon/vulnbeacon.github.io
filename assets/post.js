/* VulnBeacon post page: shows one full article for a news item, a CVE deep dive or a daily brief. */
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
  var LEVEL_LABEL = { 1: "P1 · Exploited", 2: "P2 · Critical", 3: "P3 · High risk" };

  function typePill(p) {
    var t = typeOf(p);
    return '<span class="type-pill t-' + t + '">' + esc(TYPE_LABEL[t]) + "</span>";
  }

  function levelPill(level) {
    if (!LEVEL_LABEL[level]) return "";
    return '<span class="type-pill t-cve">' + esc(LEVEL_LABEL[level]) + "</span>";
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
      var href = cveIds && cveIds[key] ? "post?id=" + encodeURIComponent(key) : alertHref({ cve: c });
      return '<a class="cve-chip" href="' + esc(href) + '">' + esc(c) + "</a>";
    }).join("") + "</div>";
  }

  function backNav(extra) {
    return '<div class="post-nav"><a class="btn sm" href="blog">← All posts</a>' + (extra || "") + "</div>";
  }

  function cveRefHtml(ref, cveIds) {
    var id = "cve-" + String(ref.cve || "").toLowerCase();
    var link = cveIds && cveIds[id] ? "post?id=" + encodeURIComponent(id) : alertHref({ cve: ref.cve });
    var out = '<div class="cve-ref">' +
      '<div class="post-top"><a class="cve-chip" href="' + esc(link) + '">' + esc(ref.cve) + "</a>" + levelPill(ref.level) + "</div>" +
      (ref.title ? '<h3>' + esc(ref.title) + "</h3>" : "") +
      '<div class="brief-stats">' +
        statHtml("CVSS score", ref.score ? Number(ref.score).toFixed(1) : "–") +
        statHtml("EPSS (30 days)", ref.epss ? pct(ref.epss) : "–") +
        statHtml("CISA KEV", ref.kev ? "Yes" : "No") +
        statHtml("Ransomware use", ref.ransomware ? "Yes" : "No") +
      "</div>";
    if ((ref.products || []).length) {
      out += '<p class="summary"><b>Affected products:</b> ' + esc(ref.products.join("; ")) + "</p>";
    }
    if (ref.action) out += '<div class="callout">' + esc(ref.action) + "</div>";
    out += '<p style="margin:12px 0 0"><a class="btn sm primary" href="' + esc(link) + '">Open the full ' + esc(ref.cve) + " writeup →</a></p>";
    return out + "</div>";
  }

  function newsHtml(p, cveIds) {
    var out = backNav() +
      '<article class="brief-post post-news">' +
      postTop(p, '<span class="post-src">' + esc(p.source || "") + "</span>") +
      '<h2 class="post-title">' + esc(p.title) + "</h2>" +
      '<p class="summary lead-para">' + esc(p.summary) + "</p>" +
      cveChips(p.cves, cveIds);
    var refs = p.cveRefs || [];
    if (refs.length) {
      out += "<h3>Vulnerabilities in this story</h3>";
      refs.forEach(function (r) { out += cveRefHtml(r, cveIds); });
    }
    out += linksHtml([{ label: "Read the full story at " + (p.source || "source"), url: p.sourceUrl }]) +
      (p.note ? '<p class="note">' + esc(p.note) + "</p>" : "") +
      "</article>";
    return out;
  }

  function cveHtml(p) {
    var dash = p.cve ? ' <a class="btn sm" href="' + alertHref({ cve: p.cve }) + '">Open in dashboard</a>' : "";
    var out = backNav(dash) +
      '<article class="brief-post post-cve">' +
      postTop(p, p.origin ? '<span class="post-src">First seen on ' + esc(p.origin) + "</span>" : "") +
      '<h2 class="post-title">' + esc(p.title || p.cve) + "</h2>" +
      '<div class="brief-stats">' +
        statHtml("CVSS score", p.score ? Number(p.score).toFixed(1) : "–") +
        statHtml("EPSS (30 days)", p.epss ? pct(p.epss) : "–") +
        statHtml("CISA KEV", p.kev ? "Yes" : "No") +
        statHtml("Ransomware use", p.ransomware ? "Yes" : "No") +
      "</div>";
    if ((p.overview || []).length) {
      out += "<h3>Overview</h3>";
      p.overview.forEach(function (para) {
        out += '<p class="summary lead-para">' + esc(para) + "</p>";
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
    var out = backNav() +
      '<article class="brief-post" data-type="brief">' +
      postTop(p) +
      '<h2 class="post-title">' + esc(p.title) + "</h2>" +
      '<p class="summary lead-para">' + esc(p.summary) + "</p>" +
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

  function render(data) {
    var view = document.getElementById("postView");
    if (!view) return;
    var id = "";
    try {
      id = new URLSearchParams(window.location.search).get("id") || "";
    } catch (e) {
      id = "";
    }
    var posts = (data && data.posts) || [];
    var cveIds = {};
    posts.forEach(function (p) { if (typeOf(p) === "cve") cveIds[p.id] = true; });
    var post = null;
    for (var i = 0; i < posts.length; i++) {
      if (posts[i].id === id) { post = posts[i]; break; }
    }
    if (!post) {
      view.innerHTML = '<div class="brief-post"><h2>Post not found</h2>' +
        '<p class="summary">This post does not exist or was removed from the feed.</p>' + backNav() + "</div>";
      return;
    }
    document.title = post.title + " — VulnBeacon";
    var t = typeOf(post);
    view.innerHTML = t === "news" ? newsHtml(post, cveIds) : t === "cve" ? cveHtml(post) : briefHtml(post);
  }

  var view = document.getElementById("postView");
  if (!view) return;
  fetch("data/blog.json?t=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(render)
    .catch(function (err) {
      view.innerHTML = '<div class="brief-post"><h2>Post unavailable</h2><p class="summary">The post could not be loaded right now (' +
        esc(err.message) + ').</p>' + backNav() + "</div>";
    });
})();
