/* VulnBeacon live dashboard logic */
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return ESC_MAP[c]; });
  }

  var state = {
    alerts: [],
    generatedAt: "",
    days: 30,
    errors: [],
    stats: {},
    level: "all",
    source: "all",
    quick: { kev: false, ransomware: false, cvss9: false, epss50: false },
    sort: "priority",
    query: "",
    watch: [],
    watchOnly: false,
    open: new Set(),
    loaded: false,
    notifyOn: false,
    lastFetch: 0,
    swReg: null
  };

  var KNOWN_KEY = "vb_known_alerts_v1";
  var WATCH_KEY = "vb_watchlist_v1";
  var NOTIFY_KEY = "vb_notify_on";
  var BRIGHT_KEY = "vb_brightness";
  var REFRESH_MS = 120000;
  var DASH_URL = "./dashboard";

  // ---------- Helpers ----------
  function relTime(iso) {
    var t = new Date(iso).getTime();
    if (!t) return "";
    var diff = Date.now() - t;
    if (diff < 0) diff = 0;
    var m = Math.floor(diff / 60000);
    if (m < 1) return "just now";
    if (m < 60) return m + "m ago";
    var h = Math.floor(m / 60);
    if (h < 24) return h + "h ago";
    var d = Math.floor(h / 24);
    if (d < 30) return d + "d ago";
    return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }

  function levelInfo(level) {
    if (level === 1) return { cls: "p1", label: "P1 · Exploited", icon: "●" };
    if (level === 2) return { cls: "p2", label: "P2 · Critical", icon: "▲" };
    return { cls: "p3", label: "P3 · High risk", icon: "◆" };
  }

  function toast(msg) {
    var el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { el.classList.remove("show"); }, 3200);
  }

  function getKnown() {
    try { return new Set(JSON.parse(localStorage.getItem(KNOWN_KEY) || "[]")); }
    catch (_) { return new Set(); }
  }
  function saveKnown(set) {
    try { localStorage.setItem(KNOWN_KEY, JSON.stringify(Array.from(set).slice(-3000))); } catch (_) {}
  }

  // ---------- Watchlist ----------
  function loadWatch() {
    try {
      var arr = JSON.parse(localStorage.getItem(WATCH_KEY) || "[]");
      if (Array.isArray(arr)) {
        state.watch = arr.map(function (t) { return String(t || "").trim().toLowerCase(); })
          .filter(function (t) { return t.length >= 2; }).slice(0, 20);
      }
    } catch (_) { state.watch = []; }
  }
  function saveWatch() {
    try { localStorage.setItem(WATCH_KEY, JSON.stringify(state.watch)); } catch (_) {}
  }
  function watchText(a) {
    return [a.cve || "", a.id, a.title, a.source, a.severity || "",
      (a.products || []).join(" "), a.summary || "", (a.reasons || []).join(" "),
      a.kev ? "known exploited kev cisa" : "", a.ransomware ? "ransomware" : ""].join(" ").toLowerCase();
  }
  function watchHits(a) {
    if (!state.watch.length) return [];
    var hay = watchText(a);
    return state.watch.filter(function (t) { return hay.indexOf(t) !== -1; });
  }
  function renderWatchChips() {
    var box = $("watchChips");
    if (!box) return;
    if (!state.watch.length) { box.innerHTML = ""; return; }
    box.innerHTML = state.watch.map(function (t) {
      return '<span class="watch-chip">' + esc(t) +
        '<button type="button" data-remove="' + esc(t) + '" aria-label="Remove ' + esc(t) + ' from watchlist" title="Remove">×</button></span>';
    }).join("");
  }
  function addWatch(raw) {
    var parts = String(raw || "").split(",");
    var added = 0;
    for (var i = 0; i < parts.length; i++) {
      var t = parts[i].trim().toLowerCase();
      if (t.length < 2) continue;
      if (state.watch.indexOf(t) !== -1) continue;
      if (state.watch.length >= 20) { toast("Watchlist is full (20 terms). Remove one term first."); break; }
      state.watch.push(t);
      added++;
    }
    if (added) {
      saveWatch();
      renderWatchChips();
      render();
      toast(added === 1 ? "Added to watchlist: " + state.watch[state.watch.length - 1] : "Added " + added + " terms to watchlist.");
    } else if (String(raw || "").trim()) {
      toast("That term is already on your watchlist.");
    }
  }

  // ---------- Notifications ----------
  async function initNotify() {
    try {
      if ("serviceWorker" in navigator) {
        state.swReg = await navigator.serviceWorker.register("./sw.js");
        await navigator.serviceWorker.ready;
      }
    } catch (_) {}

    state.notifyOn = localStorage.getItem(NOTIFY_KEY) === "1" &&
      ("Notification" in window) && Notification.permission === "granted";
    updateNotifyUI();
    if (!state.notifyOn && ("Notification" in window) && Notification.permission !== "denied") {
      $("notifyBanner").classList.remove("hidden");
    }
  }

  function updateNotifyUI() {
    var btn = $("notifyBtn");
    var txt = $("notifyBtnText");
    if (!btn || !txt) return;
    if (state.notifyOn) {
      btn.classList.add("on");
      btn.classList.remove("primary");
      txt.textContent = "Alerts ON";
      $("notifyBanner").classList.add("hidden");
    } else {
      btn.classList.remove("on");
      btn.classList.add("primary");
      txt.textContent = "Enable alerts";
      if (("Notification" in window) && Notification.permission !== "denied") {
        $("notifyBanner").classList.remove("hidden");
      }
    }
  }

  async function enableNotify() {
    if (!("Notification" in window)) {
      toast("This browser does not support notifications.");
      return;
    }
    if (Notification.permission === "denied") {
      toast("Notifications are blocked. Allow them in your browser site settings.");
      return;
    }
    var perm = await Notification.requestPermission();
    if (perm !== "granted") {
      toast("Notification permission was not given.");
      return;
    }
    saveKnown(new Set(state.alerts.map(function (a) { return a.id; })));
    state.notifyOn = true;
    localStorage.setItem(NOTIFY_KEY, "1");
    updateNotifyUI();
    toast("Phone alerts are on. You will get pinged for new P1/P2 CVEs.");
    await showNotification({
      title: "VulnBeacon alerts enabled",
      body: "You will get a notification when a new P1 or P2 CVE arrives.",
      tag: "vb-welcome",
      url: DASH_URL
    });
  }

  function disableNotify() {
    state.notifyOn = false;
    localStorage.setItem(NOTIFY_KEY, "0");
    updateNotifyUI();
    toast("Phone alerts are off.");
  }

  async function showNotification(opts) {
    try {
      if (state.swReg) {
        var reg = await navigator.serviceWorker.ready;
        await reg.showNotification(opts.title, {
          body: opts.body,
          tag: opts.tag,
          icon: "./icon.svg",
          badge: "./icon.svg",
          data: { url: opts.url || DASH_URL },
          vibrate: [120, 60, 120]
        });
        return;
      }
      var n = new Notification(opts.title, { body: opts.body, tag: opts.tag, icon: "./icon.svg" });
      n.onclick = function () { window.focus(); n.close(); };
    } catch (_) {
      try { new Notification(opts.title, { body: opts.body, tag: opts.tag }); } catch (__) {}
    }
  }

  function checkNewAlerts(alerts) {
    var known = getKnown();
    if (!known.size) {
      saveKnown(new Set(alerts.map(function (a) { return a.id; })));
      return;
    }
    var fresh = alerts.filter(function (a) {
      return (a.level === 1 || a.level === 2) && !known.has(a.id);
    });
    var added = [];
    for (var i = 0; i < alerts.length; i++) {
      if (!known.has(alerts[i].id)) { known.add(alerts[i].id); added.push(alerts[i].id); }
    }
    if (added.length) saveKnown(known);

    if (!state.notifyOn || !("Notification" in window) || Notification.permission !== "granted") return;
    var show = fresh.slice(0, 5);
    for (var j = 0; j < show.length; j++) {
      var a = show[j];
      var lv = a.level === 1 ? "P1 · EXPLOITED" : "P2 · CRITICAL";
      showNotification({
        title: lv + " — " + (a.cve || a.id),
        body: a.title + (a.products && a.products[0] ? "\n" + a.products[0] : "") + "\nSource: " + a.source,
        tag: a.id,
        url: DASH_URL
      });
    }
    if (fresh.length > show.length) {
      showNotification({
        title: "+" + (fresh.length - show.length) + " more new critical CVEs",
        body: "Open the VulnBeacon dashboard to review them.",
        tag: "vb-more",
        url: DASH_URL
      });
    }
  }

  // ---------- Data ----------
  async function load(manual) {
    var refreshBtn = $("refreshBtn");
    if (manual && refreshBtn) refreshBtn.querySelector("svg").classList.add("spin");
    try {
      var res = await fetch("data/alerts.json?t=" + Date.now(), { cache: "no-store" });
      if (!res.ok) throw new Error("Server returned " + res.status);
      var data = await res.json();
      if (data.error) throw new Error(data.error);

      state.alerts = data.alerts || [];
      state.generatedAt = data.generatedAt || "";
      state.days = data.days || 30;
      state.errors = data.errors || [];
      state.stats = data.stats || {};
      state.lastFetch = Date.now();
      state.loaded = true;
      $("errorBox").style.display = "none";

      renderStats();
      updateUpdatedLabel();
      buildSourceOptions();
      renderFeedWarning();
      checkNewAlerts(state.alerts);
      render();
      if (manual) toast("Dashboard refreshed.");
    } catch (err) {
      if (!state.loaded) {
        $("list").innerHTML = "";
        var box = $("errorBox");
        box.style.display = "block";
        box.textContent = "Could not load CVE feeds: " + err.message + ". Please try Refresh.";
      } else if (manual) {
        toast("Refresh failed: " + err.message);
      }
    } finally {
      if (refreshBtn) refreshBtn.querySelector("svg").classList.remove("spin");
    }
  }

  function renderStats() {
    var s = state.stats || {};
    var p1 = s.p1 != null ? s.p1 : state.alerts.filter(function (a) { return a.level === 1; }).length;
    var p2 = s.p2 != null ? s.p2 : state.alerts.filter(function (a) { return a.level === 2; }).length;
    var p3 = s.p3 != null ? s.p3 : state.alerts.filter(function (a) { return a.level === 3; }).length;
    $("statP1").textContent = p1;
    $("statP2").textContent = p2;
    $("statP3").textContent = p3;
    $("statKevWeek").textContent = s.kevThisWeek != null ? s.kevThisWeek : "–";
    $("statKev").textContent = (s.kevTotal != null ? Number(s.kevTotal).toLocaleString() : "–") + " in CISA KEV catalog";
    var days = state.days || 30;
    $("heroSub").textContent = state.alerts.length + " qualifying alerts in the last " + days +
      " days. Medium and low severity are filtered out. Last data change: " + (relTime(state.generatedAt) || "unknown") + ".";
    var counts = { all: state.alerts.length, 1: p1, 2: p2, 3: p3 };
    document.querySelectorAll("#levelChips .chip").forEach(function (c) {
      var key = c.getAttribute("data-level");
      var base = c.getAttribute("data-label") || c.textContent.replace(/\s*\(.*\)$/, "");
      c.setAttribute("data-label", base);
      c.textContent = base + " (" + (counts[key] || 0) + ")";
    });
  }

  function renderFeedWarning() {
    var el = $("feedWarning");
    if (!el) return;
    if (state.errors && state.errors.length) {
      el.style.display = "block";
      el.innerHTML = "<b>Feed notice:</b> one or more upstream sources gave a warning on the last run. " +
        "Data shown is from the sources that responded. <span class='mono small'>" +
        esc(state.errors.slice(0, 2).join(" · ")) + "</span>";
    } else {
      el.style.display = "none";
    }
  }

  function updateUpdatedLabel() {
    var el = $("updatedAt");
    if (!el) return;
    if (!state.generatedAt) { el.textContent = ""; return; }
    var t = Date.parse(state.generatedAt) || Date.now();
    var s = Math.max(0, Math.floor((Date.now() - t) / 1000));
    var txt = "Data last changed just now";
    if (s >= 3600) txt = "Data last changed " + Math.floor(s / 3600) + "h ago";
    else if (s >= 60) txt = "Data last changed " + Math.floor(s / 60) + "m ago";
    el.textContent = txt;
  }

  function buildSourceOptions() {
    var sel = $("sourceSelect");
    if (!sel) return;
    var cur = sel.value;
    var sources = Array.from(new Set(state.alerts.map(function (a) { return a.source; }))).sort();
    sel.innerHTML = '<option value="all">All sources</option>' +
      sources.map(function (s) { return '<option value="' + esc(s) + '">' + esc(s) + "</option>"; }).join("");
    sel.value = sources.indexOf(cur) >= 0 ? cur : "all";
    state.source = sel.value;
  }

  // ---------- Filtering / sorting ----------
  function filtered() {
    var q = state.query.trim().toLowerCase();
    var qk = state.quick;
    var items = state.alerts.filter(function (a) {
      if (state.level !== "all" && String(a.level) !== state.level) return false;
      if (state.source !== "all" && a.source !== state.source) return false;
      if (qk.kev && !a.kev) return false;
      if (qk.ransomware && !a.ransomware) return false;
      if (qk.cvss9 && !(a.score >= 9)) return false;
      if (qk.epss50 && !(a.epss >= 0.5)) return false;
      if (state.watchOnly && state.watch.length && !watchHits(a).length) return false;
      if (q) {
        var hay = watchText(a) + " " + (a.action || "");
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    if (state.sort === "newest") {
      items.sort(function (a, b) { return (Date.parse(b.published) || 0) - (Date.parse(a.published) || 0); });
    } else if (state.sort === "cvss") {
      items.sort(function (a, b) { return (b.score || 0) - (a.score || 0); });
    } else if (state.sort === "epss") {
      items.sort(function (a, b) { return (b.epss || 0) - (a.epss || 0); });
    }
    return items;
  }

  function activeFilterCount() {
    var n = 0;
    if (state.level !== "all") n++;
    if (state.source !== "all") n++;
    if (state.query.trim()) n++;
    Object.keys(state.quick).forEach(function (k) { if (state.quick[k]) n++; });
    if (state.watchOnly) n++;
    return n;
  }

  // ---------- Render ----------
  function render() {
    var items = filtered();
    $("resultCount").textContent = "Showing " + items.length + " of " + state.alerts.length + " alerts" +
      (state.watchOnly && state.watch.length ? " · watchlist only" : "");
    var clearBtn = $("clearFilters");
    if (clearBtn) clearBtn.style.display = activeFilterCount() ? "inline-flex" : "none";

    var list = $("list");
    if (!items.length) {
      list.innerHTML = '<div class="empty">No alerts match these filters. Try clearing a filter or widening the search.</div>';
      return;
    }
    var html = items.map(function (a) {
      var lv = levelInfo(a.level);
      var isOpen = state.open.has(a.id);
      var products = (a.products || []).filter(Boolean);
      var reasons = (a.reasons || []).filter(Boolean);
      var links = (a.links || []).filter(function (l) { return l && l.url; });
      var metrics = [];
      var hits = watchHits(a);
      var epssPct = (a.epss || 0) * 100;
      if (a.score > 0) metrics.push('<span class="metric" title="CVSS base score: technical severity from 0 to 10">CVSS <b>' + a.score.toFixed(1) + "</b></span>");
      if (a.epss > 0) metrics.push('<span class="metric' + (a.epss >= 0.3 ? " hot" : "") + '" title="EPSS: estimated chance of exploitation in the next 30 days">EPSS <b>' + epssPct.toFixed(1) + "%</b></span>");
      if (a.kev) metrics.push('<span class="metric kev" title="Listed in the CISA Known Exploited Vulnerabilities catalog">⚑ Known Exploited · KEV</span>');
      if (a.ransomware) metrics.push('<span class="metric hot">Ransomware use</span>');
      hits.slice(0, 2).forEach(function (t) { metrics.push('<span class="metric watch" title="Matches your watchlist">Watch: ' + esc(t) + "</span>"); });
      if (a.severity && a.severity !== "ACTIVELY EXPLOITED") {
        metrics.push('<span class="metric">' + esc(a.severity) + "</span>");
      }
      var cweReasons = reasons.filter(function (r) { return /^CWE-/.test(r); });
      var otherReasons = reasons.filter(function (r) { return !/^CWE-/.test(r); });

      return '' +
      '<article class="alert l' + a.level + (isOpen ? " open" : "") + (hits.length ? " watch-hit" : "") + '" data-id="' + esc(a.id) + '" id="alert-' + esc(a.id) + '">' +
        '<div class="alert-top">' +
          '<span class="pill ' + lv.cls + '">' + lv.icon + " " + esc(lv.label) + "</span>" +
          '<span class="cve-id">' + esc(a.cve || a.id) + "</span>" +
          '<span class="src">' + esc(a.source) + "</span>" +
          '<span class="when" title="' + esc(a.published || "") + '">' + esc(relTime(a.published)) + "</span>" +
        "</div>" +
        '<div class="alert-title">' + esc(a.title) + "</div>" +
        '<div class="meta-row">' + metrics.join("") + "</div>" +
        (products.length ? '<div class="prod">Affected: ' + esc(products.slice(0, 2).join(" · ")) + (products.length > 2 ? " +" + (products.length - 2) : "") + "</div>" : "") +
        '<span class="chev" aria-hidden="true">▼</span>' +
        '<div class="details">' +
          '<div class="detail-head">' +
            '<span class="dim small">Published ' + esc(a.published ? new Date(a.published).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "date unavailable") + " · Source " + esc(a.source) + "</span>" +
            '<button class="btn sm ghost" type="button" data-copy="' + esc(a.cve || a.id) + '">Copy CVE ID</button>' +
          "</div>" +
          (a.epss > 0
            ? '<h4>Exploit prediction (EPSS)</h4><div class="epss-wrap"><div class="epss-bar"><span style="width:' + Math.min(100, Math.max(2, epssPct)).toFixed(1) + '%"></span></div><span class="epss-val">' + epssPct.toFixed(1) + '%</span></div><p class="small dim" style="margin:0 0 12px">Estimated chance that this CVE is exploited in the next 30 days (FIRST EPSS). ' +
              (a.epss >= 0.5 ? "High chance — act early." : a.epss >= 0.3 ? "Elevated chance — review soon." : "Low forecast — still review if it is critical or in CISA KEV.") + "</p>"
            : "") +
          (otherReasons.length ? "<h4>Risk signals</h4><div class=\"tags\">" + otherReasons.map(function (r) { return '<span class="tag">' + esc(r) + "</span>"; }).join("") + "</div>" : "") +
          (cweReasons.length ? '<h4>Weakness class</h4><div class="tags">' + cweReasons.map(function (r) { return '<span class="tag">' + esc(r) + "</span>"; }).join("") + "</div>" : "") +
          (a.summary ? "<h4>Summary</h4><p>" + esc(a.summary) + "</p>" : "") +
          (products.length ? "<h4>Affected products</h4><ul>" + products.map(function (p) { return "<li>" + esc(p) + "</li>"; }).join("") + "</ul>" : "") +
          (a.action ? "<h4>Remediation / required action</h4><p>" + esc(a.action) + "</p>" : "") +
          (links.length ? '<h4>References</h4><div class="links">' + links.map(function (l) {
            return '<a href="' + esc(l.url) + '" target="_blank" rel="noopener noreferrer">' + esc(l.label) + " ↗</a>";
          }).join("") + "</div>" : "") +
        "</div>" +
      "</article>";
    }).join("");
    list.innerHTML = html;
  }

  // ---------- CSV export ----------
  function csvCell(v) {
    var s = String(v == null ? "" : v).replace(/\r?\n/g, " ");
    return '"' + s.replace(/"/g, '""') + '"';
  }
  function exportCsv() {
    var items = filtered();
    if (!items.length) { toast("No alerts to export for the current filters."); return; }
    var head = ["Priority", "CVE", "Source", "Title", "Severity", "CVSS", "EPSS", "In CISA KEV", "Ransomware", "Published", "Affected products", "Remediation", "References", "Watchlist match", "Summary"];
    var rows = items.map(function (a) {
      var p = a.level === 1 ? "P1 Exploited" : a.level === 2 ? "P2 Critical" : "P3 High";
      return [
        p, a.cve || a.id, a.source, a.title, a.severity || "",
        a.score > 0 ? a.score.toFixed(1) : "", a.epss > 0 ? a.epss.toFixed(4) : "",
        a.kev ? "Yes" : "No", a.ransomware ? "Yes" : "No", a.published || "",
        (a.products || []).join("; "), a.action || "",
        (a.links || []).map(function (l) { return l.url; }).join(" ; "), watchHits(a).join("; "), a.summary || ""
      ].map(csvCell).join(",");
    });
    var csv = "\uFEFF" + head.map(csvCell).join(",") + "\r\n" + rows.join("\r\n");
    var blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "vulnbeacon-alerts-" + new Date().toISOString().slice(0, 10) + ".csv";
    document.body.appendChild(link);
    link.click();
    setTimeout(function () { URL.revokeObjectURL(url); link.remove(); }, 600);
    toast("Exported " + items.length + " alerts to CSV.");
  }

  // ---------- Events ----------
  $("list").addEventListener("click", function (e) {
    var copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      e.stopPropagation();
      var id = copyBtn.getAttribute("data-copy");
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(id).then(function () { toast("Copied " + id); },
          function () { toast("Copy failed. Select the CVE ID manually."); });
      } else {
        toast("Copy not supported in this browser.");
      }
      return;
    }
    if (e.target.closest("a")) return;
    var card = e.target.closest(".alert");
    if (!card) return;
    var alertId = card.getAttribute("data-id");
    if (!alertId) return;
    if (state.open.has(alertId)) state.open.delete(alertId); else state.open.add(alertId);
    card.classList.toggle("open");
  });

  var searchTimer;
  $("searchInput").addEventListener("input", function (e) {
    clearTimeout(searchTimer);
    var v = e.target.value;
    searchTimer = setTimeout(function () { state.query = v; render(); }, 140);
  });

  $("levelChips").addEventListener("click", function (e) {
    var chip = e.target.closest(".chip");
    if (!chip) return;
    $("levelChips").querySelectorAll(".chip").forEach(function (c) { c.classList.remove("active"); });
    chip.classList.add("active");
    state.level = chip.getAttribute("data-level");
    render();
  });

  document.querySelectorAll(".chip.quick").forEach(function (chip) {
    chip.addEventListener("click", function () {
      var key = chip.getAttribute("data-quick");
      state.quick[key] = !state.quick[key];
      chip.classList.toggle("active", state.quick[key]);
      chip.setAttribute("aria-pressed", state.quick[key] ? "true" : "false");
      render();
    });
  });

  $("sourceSelect").addEventListener("change", function (e) { state.source = e.target.value; render(); });
  $("sortSelect").addEventListener("change", function (e) { state.sort = e.target.value; render(); });
  $("refreshBtn").addEventListener("click", function () { load(true); });
  var exportBtn = $("exportBtn");
  if (exportBtn) exportBtn.addEventListener("click", exportCsv);

  var clearBtn = $("clearFilters");
  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      state.level = "all";
      state.source = "all";
      state.query = "";
      state.quick = { kev: false, ransomware: false, cvss9: false, epss50: false };
      state.watchOnly = false;
      var wob = $("watchOnlyBtn");
      if (wob) { wob.classList.remove("active"); wob.setAttribute("aria-pressed", "false"); }
      $("searchInput").value = "";
      $("sourceSelect").value = "all";
      $("levelChips").querySelectorAll(".chip").forEach(function (c) {
        c.classList.toggle("active", c.getAttribute("data-level") === "all");
      });
      document.querySelectorAll(".chip.quick").forEach(function (c) {
        c.classList.remove("active");
        c.setAttribute("aria-pressed", "false");
      });
      render();
    });
  }

  $("watchAddBtn").addEventListener("click", function () {
    var input = $("watchInput");
    addWatch(input.value);
    input.value = "";
    input.focus();
  });
  $("watchInput").addEventListener("keydown", function (e) {
    if (e.key === "Enter") {
      e.preventDefault();
      $("watchAddBtn").click();
    }
  });
  $("watchChips").addEventListener("click", function (e) {
    var btn = e.target.closest("[data-remove]");
    if (!btn) return;
    var term = btn.getAttribute("data-remove");
    state.watch = state.watch.filter(function (t) { return t !== term; });
    saveWatch();
    renderWatchChips();
    render();
    toast("Removed from watchlist: " + term);
  });
  $("watchOnlyBtn").addEventListener("click", function () {
    if (!state.watch.length) {
      toast("Add a watchlist term first (for example apache or cisco).");
      return;
    }
    state.watchOnly = !state.watchOnly;
    this.classList.toggle("active", state.watchOnly);
    this.setAttribute("aria-pressed", state.watchOnly ? "true" : "false");
    render();
  });

  $("notifyBtn").addEventListener("click", function () {
    if (state.notifyOn) disableNotify(); else enableNotify();
  });
  var nb = $("notifyBannerBtn");
  if (nb) nb.addEventListener("click", enableNotify);

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && state.loaded && Date.now() - state.lastFetch > REFRESH_MS) load(false);
  });

  // ---------- Brightness ----------
  function applyBrightness(v) {
    var val = Math.min(140, Math.max(60, parseInt(v, 10) || 100));
    var f = "brightness(" + val + "%)";
    document.querySelectorAll(".site-header, .dash-main, .site-footer").forEach(function (el) {
      el.style.filter = f;
    });
    $("brightnessVal").textContent = val + "%";
    $("brightnessRange").value = val;
  }
  function initBrightness() {
    var saved = 100;
    try { saved = parseInt(localStorage.getItem(BRIGHT_KEY) || "100", 10) || 100; } catch (_) {}
    applyBrightness(saved);
    $("brightnessRange").addEventListener("input", function (e) {
      var v = parseInt(e.target.value, 10) || 100;
      applyBrightness(v);
      try { localStorage.setItem(BRIGHT_KEY, String(v)); } catch (_) {}
    });
  }

  // ---------- Deep link (?cve=...&level=1) ----------
  function applyDeepLink() {
    try {
      var params = new URLSearchParams(window.location.search);
      var level = params.get("level");
      if (level && ["1", "2", "3"].indexOf(level) >= 0) {
        state.level = level;
        $("levelChips").querySelectorAll(".chip").forEach(function (c) {
          c.classList.toggle("active", c.getAttribute("data-level") === level);
        });
        render();
      }
      var cve = params.get("cve");
      if (cve) {
        state.query = "";
        var match = state.alerts.find(function (a) { return (a.cve || a.id).toLowerCase() === cve.toLowerCase(); });
        if (match) {
          state.open.add(match.id);
          render();
          var el = document.getElementById("alert-" + match.id);
          if (el) {
            el.scrollIntoView({ behavior: "smooth", block: "center" });
            el.style.borderColor = "rgba(56,189,248,.7)";
            setTimeout(function () { el.style.borderColor = ""; }, 2400);
          }
        } else {
          toast("CVE " + cve + " was not found in the current " + (state.days || 30) + "-day window.");
        }
      }
    } catch (_) {}
  }

  // ---------- Boot ----------
  loadWatch();
  renderWatchChips();
  initNotify();
  initBrightness();
  load(false).then(applyDeepLink);
  setInterval(function () { if (!document.hidden) load(false); }, REFRESH_MS);
  setInterval(updateUpdatedLabel, 30000);
})();
