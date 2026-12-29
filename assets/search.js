/* VulnBeacon CVE search with live suggestions */
(function () {
  "use strict";

  var ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return ESC_MAP[c]; });
  }
  function norm(s) { return String(s == null ? "" : s).toLowerCase(); }
  function byId(id) { return document.getElementById(id); }

  var alertsPromise = null;
  function loadAlerts() {
    if (!alertsPromise) {
      alertsPromise = fetch("data/alerts.json?t=" + Date.now(), { cache: "no-store" })
        .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
        .then(function (d) { return Array.isArray(d.alerts) ? d.alerts : []; })
        .catch(function () { return []; });
    }
    return alertsPromise;
  }

  function hay(a) {
    return norm([
      a.cve || "", a.id || "", a.title || "", (a.products || []).join(" "),
      a.source || "", a.summary || ""
    ].join(" "));
  }

  function matchAlerts(alerts, q) {
    var query = norm(q).trim();
    if (query.length < 2) return [];
    var tokens = query.split(/\s+/);
    var out = [];
    for (var i = 0; i < alerts.length; i++) {
      var a = alerts[i];
      var h = hay(a);
      var ok = true;
      for (var t = 0; t < tokens.length; t++) {
        if (h.indexOf(tokens[t]) === -1) { ok = false; break; }
      }
      if (!ok) continue;
      var cve = norm(a.cve || a.id);
      var rank = cve === query ? 0 : cve.indexOf(query) === 0 ? 1 : cve.indexOf(query) !== -1 ? 2 : 3;
      out.push({ a: a, rank: rank });
    }
    out.sort(function (x, y) {
      if (x.rank !== y.rank) return x.rank - y.rank;
      if (x.a.level !== y.a.level) return x.a.level - y.a.level;
      return (y.a.score || 0) - (x.a.score || 0);
    });
    return out.slice(0, 6).map(function (x) { return x.a; });
  }

  function levelCls(l) { return l === 1 ? "p1" : l === 2 ? "p2" : "p3"; }
  function levelTag(l) { return l === 1 ? "P1" : l === 2 ? "P2" : "P3"; }

  function attach(input, box) {
    if (!input || !box) return null;
    var items = [];
    var active = -1;

    function hide() {
      box.hidden = true;
      input.setAttribute("aria-expanded", "false");
      active = -1;
    }
    function show() {
      var q = input.value.trim();
      if (q.length < 2) { hide(); return; }
      loadAlerts().then(function (alerts) {
        if (input.value.trim() !== q) return;
        items = matchAlerts(alerts, q);
        if (!items.length) {
          box.innerHTML = '<div class="sug-empty">No matching CVE found in the current 7-day window.</div>';
          box.hidden = false;
          input.setAttribute("aria-expanded", "true");
          active = -1;
          return;
        }
        box.innerHTML = items.map(function (a, idx) {
          return '<button type="button" class="sug-item" role="option" data-idx="' + idx + '" data-cve="' + esc(a.cve || a.id) + '">' +
            '<span class="pill ' + levelCls(a.level) + '">' + levelTag(a.level) + "</span>" +
            '<span class="cve">' + esc(a.cve || a.id) + "</span>" +
            '<span class="t">' + esc(a.title) + "</span>" +
            "</button>";
        }).join("");
        box.hidden = false;
        input.setAttribute("aria-expanded", "true");
      });
    }
    function pick(idx) {
      var a = items[idx];
      if (!a) return;
      window.location.href = "dashboard.html?cve=" + encodeURIComponent(a.cve || a.id);
    }
    function updateActive(delta) {
      if (box.hidden || !items.length) return;
      var btns = box.querySelectorAll(".sug-item");
      if (!btns.length) return;
      active = (active + delta + btns.length) % btns.length;
      for (var i = 0; i < btns.length; i++) btns[i].classList.toggle("active", i === active);
      btns[active].scrollIntoView({ block: "nearest" });
    }

    input.addEventListener("input", function () { active = -1; show(); });
    input.addEventListener("focus", function () { if (input.value.trim().length >= 2) show(); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); updateActive(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); updateActive(-1); }
      else if (e.key === "Escape") { hide(); }
      else if (e.key === "Enter" && !box.hidden && active >= 0) {
        e.preventDefault();
        pick(active);
      }
    });
    box.addEventListener("click", function (e) {
      var btn = e.target.closest ? e.target.closest(".sug-item") : null;
      if (!btn) return;
      var idx = parseInt(btn.getAttribute("data-idx"), 10);
      if (!isNaN(idx)) pick(idx);
    });
    document.addEventListener("click", function (e) {
      if (!e.target.closest || !e.target.closest("form.cve-search, .search")) hide();
    });
    return { hide: hide };
  }

  // Homepage search bar: suggestions while typing, Enter picks the first match.
  var homeForm = byId("homeSearch");
  var homeInput = byId("homeSearchInput");
  if (homeForm && homeInput) {
    attach(homeInput, byId("homeSearchSuggest"));
    homeForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var q = homeInput.value.trim();
      if (q.length < 2) { homeInput.focus(); return; }
      loadAlerts().then(function (alerts) {
        var found = matchAlerts(alerts, q);
        if (found.length) {
          window.location.href = "dashboard.html?cve=" + encodeURIComponent(found[0].cve || found[0].id);
        } else {
          window.location.href = "dashboard.html?q=" + encodeURIComponent(q);
        }
      });
    });
  }

  // Dashboard search box: suggestions open the matching CVE card.
  var dashInput = byId("searchInput");
  var dashSuggest = byId("dashSearchSuggest");
  if (dashInput && dashSuggest) {
    attach(dashInput, dashSuggest);
  }

  // Dashboard keyword deep link (?q=...): apply the query after the feed loads.
  if (byId("list") && byId("resultCount")) {
    var params = null;
    try { params = new URLSearchParams(window.location.search); } catch (_) {}
    var qParam = params ? params.get("q") : "";
    if (qParam) {
      var tries = 0;
      var timer = setInterval(function () {
        tries++;
        var rc = byId("resultCount");
        var input = byId("searchInput");
        if (rc && /^Showing/.test(rc.textContent || "")) {
          clearInterval(timer);
          if (input) {
            input.value = qParam;
            var ev;
            try { ev = new Event("input", { bubbles: true }); }
            catch (_) { ev = document.createEvent("Event"); ev.initEvent("input", true, true); }
            input.dispatchEvent(ev);
            input.focus();
          }
        } else if (tries > 80) {
          clearInterval(timer);
        }
      }, 150);
    }
  }
})();
