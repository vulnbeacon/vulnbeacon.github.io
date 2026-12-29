#!/usr/bin/env python3
"""Site update: dashboard watchlist, KEV/EPSS badges, docs/privacy notes, footer Cookies removal.

Safe to run more than once: each replacement is skipped when the old text is absent.
"""
import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def patch(path, pairs):
    full = os.path.join(ROOT, path)
    with open(full, encoding="utf-8") as f:
        text = f.read()
    orig = text
    for old, new in pairs:
        if old in text:
            text = text.replace(old, new, 1)
    if text != orig:
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"updated {path}")
    else:
        print(f"no change {path}")


DASHBOARD_HTML = [
    (
        '      </select>\n    </div>\n\n    <div class="tool-row">',
        '      </select>\n    </div>\n\n'
        '    <div class="watch-panel">\n'
        '      <div class="watch-head">\n'
        '        <span class="watch-title">My watchlist</span>\n'
        '        <span class="small dim">Saved in this browser only. Add vendors, products or keywords (for example apache, cisco, openssl).</span>\n'
        '      </div>\n'
        '      <div class="watch-add">\n'
        '        <input type="text" id="watchInput" placeholder="Add vendor, product or keyword…" autocomplete="off" aria-label="Add watchlist keyword" />\n'
        '        <button class="btn sm primary" type="button" id="watchAddBtn">Add</button>\n'
        '        <button class="chip quick" type="button" id="watchOnlyBtn" aria-pressed="false" title="Show only alerts that match my watchlist">Watchlist only</button>\n'
        '      </div>\n'
        '      <div class="watch-chips" id="watchChips"></div>\n'
        '    </div>\n\n'
        '    <div class="tool-row">',
    ),
    (
        '      Priority model: P1 = actively exploited in CISA KEV · P2 = critical (CVSS 9.0+ or EPSS ≥ 50%) · P3 = high risk (CVSS 7.0–8.9).\n'
        '      Read the full <a href="methodology.html">methodology and limitations</a>. Data refreshes every 15 minutes via GitHub Actions; this page checks for updates every 2 minutes.',
        '      Priority model: P1 = actively exploited in CISA KEV · P2 = critical (CVSS 9.0+ or EPSS ≥ 50%) · P3 = high risk (CVSS 7.0–8.9).\n'
        '      KEV means confirmed exploitation. EPSS estimates the chance that a CVE is exploited in the next 30 days. Your watchlist is stored only in this browser.\n'
        '      Read the full <a href="methodology.html">methodology and limitations</a>. Data refreshes every 15 minutes via GitHub Actions; this page checks for updates every 2 minutes.',
    ),
]

DASHBOARD_JS = [
    (
        '  var KNOWN_KEY = "vb_known_alerts_v1";',
        '  var KNOWN_KEY = "vb_known_alerts_v1";\n  var WATCH_KEY = "vb_watchlist_v1";',
    ),
    (
        '    query: "",\n    open: new Set(),',
        '    query: "",\n    watch: [],\n    watchOnly: false,\n    open: new Set(),',
    ),
    (
        '  function saveKnown(set) {\n    try { localStorage.setItem(KNOWN_KEY, JSON.stringify(Array.from(set).slice(-3000))); } catch (_) {}\n  }',
        '  function saveKnown(set) {\n    try { localStorage.setItem(KNOWN_KEY, JSON.stringify(Array.from(set).slice(-3000))); } catch (_) {}\n  }\n\n'
        '  // ---------- Watchlist ----------\n'
        '  function loadWatch() {\n'
        '    try {\n'
        '      var arr = JSON.parse(localStorage.getItem(WATCH_KEY) || "[]");\n'
        '      if (Array.isArray(arr)) {\n'
        '        state.watch = arr.map(function (t) { return String(t || "").trim().toLowerCase(); })\n'
        '          .filter(function (t) { return t.length >= 2; }).slice(0, 20);\n'
        '      }\n'
        '    } catch (_) { state.watch = []; }\n'
        '  }\n'
        '  function saveWatch() {\n'
        '    try { localStorage.setItem(WATCH_KEY, JSON.stringify(state.watch)); } catch (_) {}\n'
        '  }\n'
        '  function watchText(a) {\n'
        '    return [a.cve || "", a.id, a.title, a.source, a.severity || "",\n'
        '      (a.products || []).join(" "), a.summary || "", (a.reasons || []).join(" "),\n'
        '      a.kev ? "known exploited kev cisa" : "", a.ransomware ? "ransomware" : ""].join(" ").toLowerCase();\n'
        '  }\n'
        '  function watchHits(a) {\n'
        '    if (!state.watch.length) return [];\n'
        '    var hay = watchText(a);\n'
        '    return state.watch.filter(function (t) { return hay.indexOf(t) !== -1; });\n'
        '  }\n'
        '  function renderWatchChips() {\n'
        '    var box = $("watchChips");\n'
        '    if (!box) return;\n'
        '    if (!state.watch.length) { box.innerHTML = ""; return; }\n'
        '    box.innerHTML = state.watch.map(function (t) {\n'
        '      return \'<span class="watch-chip">\' + esc(t) +\n'
        '        \'<button type="button" data-remove="\' + esc(t) + \'" aria-label="Remove \' + esc(t) + \' from watchlist" title="Remove">×</button></span>\';\n'
        '    }).join("");\n'
        '  }\n'
        '  function addWatch(raw) {\n'
        '    var parts = String(raw || "").split(",");\n'
        '    var added = 0;\n'
        '    for (var i = 0; i < parts.length; i++) {\n'
        '      var t = parts[i].trim().toLowerCase();\n'
        '      if (t.length < 2) continue;\n'
        '      if (state.watch.indexOf(t) !== -1) continue;\n'
        '      if (state.watch.length >= 20) { toast("Watchlist is full (20 terms). Remove one term first."); break; }\n'
        '      state.watch.push(t);\n'
        '      added++;\n'
        '    }\n'
        '    if (added) {\n'
        '      saveWatch();\n'
        '      renderWatchChips();\n'
        '      render();\n'
        '      toast(added === 1 ? "Added to watchlist: " + state.watch[state.watch.length - 1] : "Added " + added + " terms to watchlist.");\n'
        '    } else if (String(raw || "").trim()) {\n'
        '      toast("That term is already on your watchlist.");\n'
        '    }\n'
        '  }',
    ),
    (
        '      if (qk.epss50 && !(a.epss >= 0.5)) return false;\n'
        '      if (q) {\n'
        '        var hay = [a.cve || "", a.id, a.title, a.source, (a.products || []).join(" "),\n'
        '          a.summary || "", (a.reasons || []).join(" ")].join(" ").toLowerCase();\n'
        '        if (hay.indexOf(q) === -1) return false;\n'
        '      }\n'
        '      return true;',
        '      if (qk.epss50 && !(a.epss >= 0.5)) return false;\n'
        '      if (state.watchOnly && state.watch.length && !watchHits(a).length) return false;\n'
        '      if (q) {\n'
        '        var hay = watchText(a) + " " + (a.action || "");\n'
        '        if (hay.indexOf(q) === -1) return false;\n'
        '      }\n'
        '      return true;',
    ),
    (
        '    Object.keys(state.quick).forEach(function (k) { if (state.quick[k]) n++; });\n    return n;',
        '    Object.keys(state.quick).forEach(function (k) { if (state.quick[k]) n++; });\n    if (state.watchOnly) n++;\n    return n;',
    ),
    (
        '    var items = filtered();\n    $("resultCount").textContent = "Showing " + items.length + " of " + state.alerts.length + " alerts";',
        '    var items = filtered();\n    $("resultCount").textContent = "Showing " + items.length + " of " + state.alerts.length + " alerts" +\n'
        '      (state.watchOnly && state.watch.length ? " · watchlist only" : "");',
    ),
    (
        '      var metrics = [];\n'
        '      if (a.score > 0) metrics.push(\'<span class="metric">CVSS <b>\' + a.score.toFixed(1) + "</b></span>");\n'
        '      if (a.epss > 0) metrics.push(\'<span class="metric\' + (a.epss >= 0.3 ? " hot" : "") + \'\">EPSS <b>\' + (a.epss * 100).toFixed(1) + "%</b></span>");\n'
        '      if (a.kev) metrics.push(\'<span class="metric hot">In CISA KEV</span>\');\n'
        '      if (a.ransomware) metrics.push(\'<span class="metric hot">Ransomware use</span>\');',
        '      var metrics = [];\n'
        '      var hits = watchHits(a);\n'
        '      var epssPct = (a.epss || 0) * 100;\n'
        '      if (a.score > 0) metrics.push(\'<span class="metric" title="CVSS base score: technical severity from 0 to 10">CVSS <b>\' + a.score.toFixed(1) + "</b></span>");\n'
        '      if (a.epss > 0) metrics.push(\'<span class="metric\' + (a.epss >= 0.3 ? " hot" : "") + \'" title="EPSS: estimated chance of exploitation in the next 30 days">EPSS <b>\' + epssPct.toFixed(1) + "%</b></span>");\n'
        '      if (a.kev) metrics.push(\'<span class="metric kev" title="Listed in the CISA Known Exploited Vulnerabilities catalog">⚑ Known Exploited · KEV</span>\');\n'
        '      if (a.ransomware) metrics.push(\'<span class="metric hot">Ransomware use</span>\');\n'
        '      hits.slice(0, 2).forEach(function (t) { metrics.push(\'<span class="metric watch" title="Matches your watchlist">Watch: \' + esc(t) + "</span>"); });',
    ),
    (
        '      \'<article class="alert l\' + a.level + (isOpen ? " open" : "") + \'" data-id="\' + esc(a.id) + \'" id="alert-\' + esc(a.id) + \'">\' +',
        '      \'<article class="alert l\' + a.level + (isOpen ? " open" : "") + (hits.length ? " watch-hit" : "") + \'" data-id="\' + esc(a.id) + \'" id="alert-\' + esc(a.id) + \'">\' +',
    ),
    (
        '            \'<button class="btn sm ghost" type="button" data-copy="\' + esc(a.cve || a.id) + \'">Copy CVE ID</button>\' +\n'
        '          "</div>" +\n'
        '          (otherReasons.length ?',
        '            \'<button class="btn sm ghost" type="button" data-copy="\' + esc(a.cve || a.id) + \'">Copy CVE ID</button>\' +\n'
        '          "</div>" +\n'
        '          (a.epss > 0\n'
        '            ? \'<h4>Exploit prediction (EPSS)</h4><div class="epss-wrap"><div class="epss-bar"><span style="width:\' + Math.min(100, Math.max(2, epssPct)).toFixed(1) + \'%"></span></div><span class="epss-val">\' + epssPct.toFixed(1) + \'%</span></div><p class="small dim" style="margin:0 0 12px">Estimated chance that this CVE is exploited in the next 30 days (FIRST EPSS). \' +\n'
        '              (a.epss >= 0.5 ? "High chance — act early." : a.epss >= 0.3 ? "Elevated chance — review soon." : "Low forecast — still review if it is critical or in CISA KEV.") + "</p>"\n'
        '            : "") +\n'
        '          (otherReasons.length ?',
    ),
    (
        '    var head = ["Priority", "CVE", "Source", "Title", "Severity", "CVSS", "EPSS", "In CISA KEV", "Ransomware", "Published", "Affected products", "Remediation", "References", "Summary"];',
        '    var head = ["Priority", "CVE", "Source", "Title", "Severity", "CVSS", "EPSS", "In CISA KEV", "Ransomware", "Published", "Affected products", "Remediation", "References", "Watchlist match", "Summary"];',
    ),
    (
        '        (a.links || []).map(function (l) { return l.url; }).join(" ; "), a.summary || ""',
        '        (a.links || []).map(function (l) { return l.url; }).join(" ; "), watchHits(a).join("; "), a.summary || ""',
    ),
    (
        '  $("notifyBtn").addEventListener("click", function () {\n    if (state.notifyOn) disableNotify(); else enableNotify();\n  });',
        '  $("watchAddBtn").addEventListener("click", function () {\n'
        '    var input = $("watchInput");\n'
        '    addWatch(input.value);\n'
        '    input.value = "";\n'
        '    input.focus();\n'
        '  });\n'
        '  $("watchInput").addEventListener("keydown", function (e) {\n'
        '    if (e.key === "Enter") {\n'
        '      e.preventDefault();\n'
        '      $("watchAddBtn").click();\n'
        '    }\n'
        '  });\n'
        '  $("watchChips").addEventListener("click", function (e) {\n'
        '    var btn = e.target.closest("[data-remove]");\n'
        '    if (!btn) return;\n'
        '    var term = btn.getAttribute("data-remove");\n'
        '    state.watch = state.watch.filter(function (t) { return t !== term; });\n'
        '    saveWatch();\n'
        '    renderWatchChips();\n'
        '    render();\n'
        '    toast("Removed from watchlist: " + term);\n'
        '  });\n'
        '  $("watchOnlyBtn").addEventListener("click", function () {\n'
        '    if (!state.watch.length) {\n'
        '      toast("Add a watchlist term first (for example apache or cisco).");\n'
        '      return;\n'
        '    }\n'
        '    state.watchOnly = !state.watchOnly;\n'
        '    this.classList.toggle("active", state.watchOnly);\n'
        '    this.setAttribute("aria-pressed", state.watchOnly ? "true" : "false");\n'
        '    render();\n'
        '  });\n\n'
        '  $("notifyBtn").addEventListener("click", function () {\n    if (state.notifyOn) disableNotify(); else enableNotify();\n  });',
    ),
    (
        '      state.quick = { kev: false, ransomware: false, cvss9: false, epss50: false };\n      $("searchInput").value = "";',
        '      state.quick = { kev: false, ransomware: false, cvss9: false, epss50: false };\n'
        '      state.watchOnly = false;\n'
        '      var wob = $("watchOnlyBtn");\n'
        '      if (wob) { wob.classList.remove("active"); wob.setAttribute("aria-pressed", "false"); }\n'
        '      $("searchInput").value = "";',
    ),
    (
        '  // ---------- Boot ----------\n  initNotify();',
        '  // ---------- Boot ----------\n  loadWatch();\n  renderWatchChips();\n  initNotify();',
    ),
]

SITE_CSS = [
    (
        '.tool-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; justify-content: space-between; margin: 10px 0 0; }',
        '.watch-panel {\n'
        '  margin: 12px 0 0; border: 1px solid var(--border); background: rgba(13, 22, 40, 0.6);\n'
        '  border-radius: 12px; padding: 12px 14px; display: grid; gap: 10px;\n'
        '}\n'
        '.watch-head { display: flex; flex-wrap: wrap; gap: 4px 10px; align-items: baseline; }\n'
        '.watch-title { font-size: 12px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); }\n'
        '.watch-add { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }\n'
        '.watch-add input {\n'
        '  flex: 1 1 220px; min-width: 180px; padding: 9px 11px; border-radius: 10px;\n'
        '  border: 1px solid var(--border); background: var(--panel); color: var(--text);\n'
        '  font-size: 13px; outline: none; transition: border-color 0.16s, box-shadow 0.16s;\n'
        '}\n'
        '.watch-add input::placeholder { color: var(--dim); }\n'
        '.watch-add input:focus { border-color: rgba(56, 189, 248, 0.6); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.12); }\n'
        '.watch-chips { display: flex; flex-wrap: wrap; gap: 6px; }\n'
        '.watch-chips:empty { display: none; }\n'
        '.watch-chip {\n'
        '  display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 650;\n'
        '  padding: 5px 8px 5px 11px; border-radius: 999px;\n'
        '  border: 1px solid rgba(56, 189, 248, 0.35); background: rgba(56, 189, 248, 0.1); color: #c8ecff;\n'
        '}\n'
        '.watch-chip button {\n'
        '  border: 0; background: none; color: inherit; cursor: pointer;\n'
        '  padding: 0 2px; font-size: 14px; line-height: 1; opacity: 0.75;\n'
        '}\n'
        '.watch-chip button:hover { opacity: 1; }\n'
        '.alert.watch-hit { box-shadow: inset 0 0 0 1px rgba(56, 189, 248, 0.28); }\n'
        '.metric.kev { color: #ffb3ad; border-color: rgba(255, 77, 109, 0.45); background: rgba(255, 77, 109, 0.14); font-weight: 700; }\n'
        '.metric.watch { color: #bfe9ff; border-color: rgba(56, 189, 248, 0.4); background: rgba(56, 189, 248, 0.1); }\n'
        '.epss-wrap { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }\n'
        '.epss-bar { flex: 1; height: 8px; border-radius: 999px; background: rgba(255, 255, 255, 0.07); overflow: hidden; }\n'
        '.epss-bar span { display: block; height: 100%; border-radius: 999px; background: linear-gradient(90deg, #38bdf8, #ff4d6d); }\n'
        '.epss-val { font-size: 13px; font-weight: 800; color: var(--text); font-variant-numeric: tabular-nums; min-width: 52px; text-align: right; }\n\n'
        '.tool-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; justify-content: space-between; margin: 10px 0 0; }',
    ),
    (
        '  .tool-row { align-items: flex-start; flex-direction: column; }',
        '  .tool-row { align-items: flex-start; flex-direction: column; }\n  .watch-add input { flex: 1 1 100%; }',
    ),
]

DOCS_HTML = [
    (
        '      <li><b>Quick filters</b> narrow to In CISA KEV, Ransomware use, CVSS ≥ 9.0 or EPSS ≥ 50%. Multiple quick filters combine with AND.</li>\n'
        '      <li><b>Sort</b> by priority (default), newest first, highest CVSS or highest EPSS.</li>\n'
        '      <li><b>Clear filters</b> resets all filters and the search box at once.</li>',
        '      <li><b>Quick filters</b> narrow to In CISA KEV, Ransomware use, CVSS ≥ 9.0 or EPSS ≥ 50%. Multiple quick filters combine with AND.</li>\n'
        '      <li><b>My watchlist</b> saves your own vendors, products or keywords (for example apache, cisco, openssl) in this browser. Matching alerts show a <b>Watch</b> tag. Select <b>Watchlist only</b> to show just those alerts.</li>\n'
        '      <li><b>Sort</b> by priority (default), newest first, highest CVSS or highest EPSS.</li>\n'
        '      <li><b>Clear filters</b> resets all filters, the watchlist-only switch and the search box at once.</li>',
    ),
    (
        '    <h3>Export to CSV</h3>',
        '    <h3>KEV, CVSS and EPSS badges</h3>\n'
        '    <ul>\n'
        '      <li><b>Known Exploited · KEV</b> means the CVE is in the CISA Known Exploited Vulnerabilities catalog, so exploitation is confirmed.</li>\n'
        '      <li><b>CVSS</b> is the technical severity score from the source, 0 to 10.</li>\n'
        '      <li><b>EPSS</b> is the estimated chance (0–100%) that the CVE is exploited in the next 30 days. Select a card to see the EPSS bar and a short explanation. A low EPSS does not make a critical CVE safe to ignore.</li>\n'
        '    </ul>\n'
        '    <h3>Export to CSV</h3>',
    ),
    (
        'The file includes priority, CVE, source, title, severity, CVSS, EPSS, KEV and ransomware flags, published date, affected products, remediation, references and summary.',
        'The file includes priority, CVE, source, title, severity, CVSS, EPSS, KEV and ransomware flags, published date, affected products, remediation, references, watchlist matches and summary.',
    ),
]

PRIVACY_HTML = [
    (
        '          <tr><td><code>vb_known_alerts_v1</code></td><td>Stores the IDs of alerts already seen, so notifications fire only for new CVEs.</td></tr>',
        '          <tr><td><code>vb_known_alerts_v1</code></td><td>Stores the IDs of alerts already seen, so notifications fire only for new CVEs.</td></tr>\n'
        '          <tr><td><code>vb_watchlist_v1</code></td><td>Stores your watchlist keywords (vendors, products or terms) so the dashboard can filter and highlight matching CVEs.</td></tr>',
    ),
]


def main():
    # Footer: remove the Cookies link from every HTML page.
    cookie_line = '        <a href="privacy.html#cookies">Cookies</a>\n'
    for path in sorted(glob.glob(os.path.join(ROOT, "*.html"))):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if cookie_line in text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text.replace(cookie_line, ""))
            print(f"updated {os.path.basename(path)} (footer Cookies link removed)")

    patch("dashboard.html", DASHBOARD_HTML)
    patch("assets/dashboard.js", DASHBOARD_JS)
    patch("assets/site.css", SITE_CSS)
    patch("docs.html", DOCS_HTML)
    patch("privacy.html", PRIVACY_HTML)


if __name__ == "__main__":
    main()
