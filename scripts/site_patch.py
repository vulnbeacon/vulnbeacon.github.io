#!/usr/bin/env python3
"""One-time site update: security meta tags, external scripts, CVE search box."""
import pathlib
import re

ROOT = pathlib.Path(".")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; "
       "worker-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
       "upgrade-insecure-requests")
META = (
    '<meta name="author" content="Suresh Mahto" />\n'
    '<meta name="referrer" content="strict-origin-when-cross-origin" />\n'
    '<meta http-equiv="Content-Security-Policy" content="' + CSP + '" />'
)
THEME = '<meta name="theme-color" content="#060a13" />'
EXTRAS_LINK = '<link rel="stylesheet" href="assets/extras.css" />'

SEARCH_FORM = '''        <form class="cve-search" id="homeSearch" role="search" action="dashboard.html" method="get" autocomplete="off">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
          <input type="search" id="homeSearchInput" name="q" placeholder="Search CVE, product or vendor…" aria-label="Search CVE" aria-autocomplete="list" aria-controls="homeSearchSuggest" aria-expanded="false" />
          <button class="btn primary sm" type="submit">Search</button>
          <div class="search-suggest" id="homeSearchSuggest" role="listbox" hidden></div>
        </form>
'''


def must_replace(text, old, new, path):
    if old not in text:
        raise SystemExit(f"pattern not found in {path}: {old[:70]!r}")
    return text.replace(old, new, 1)


def move_inline_script(text, start_marker, end_marker, replacement):
    i = text.index(start_marker) + len(start_marker)
    j = text.index(end_marker, i)
    js = text[i:j]
    text = text[:text.index(start_marker)] + replacement + text[j + len(end_marker):]
    return text, js


def main():
    # 1. Security + author meta on every HTML page
    for p in sorted(ROOT.glob("*.html")):
        text = p.read_text(encoding="utf-8")
        if "Content-Security-Policy" not in text:
            text = must_replace(text, THEME, THEME + "\n" + META, p.name)
        p.write_text(text, encoding="utf-8")

    # 2. index.html: search bar, stylesheet, external scripts
    p = ROOT / "index.html"
    text = p.read_text(encoding="utf-8")
    if "homeSearch" not in text:
        text = must_replace(text, '        <p class="hero-note">', SEARCH_FORM + '        <p class="hero-note">', p.name)
    if "assets/search.css" not in text:
        text = must_replace(text, EXTRAS_LINK, EXTRAS_LINK + '\n<link rel="stylesheet" href="assets/search.css" />', p.name)
    start_marker = '<script src="assets/blog.js"></script>\n<script>\n'
    if start_marker in text:
        text, js = move_inline_script(
            text, start_marker, '\n</script>\n</body>',
            '<script src="assets/blog.js"></script>\n'
            '<script src="assets/search.js"></script>\n'
            '<script src="assets/home.js"></script>\n</body>'
        )
        (ROOT / "assets" / "home.js").write_text("/* VulnBeacon homepage live snapshot */\n" + js + "\n", encoding="utf-8")
    elif 'assets/home.js' not in text:
        raise SystemExit("index inline script not found")
    p.write_text(text, encoding="utf-8")

    # 3. dashboard.html: suggestion box, stylesheet, script
    p = ROOT / "dashboard.html"
    text = p.read_text(encoding="utf-8")
    if "assets/search.css" not in text:
        text = must_replace(text, EXTRAS_LINK, EXTRAS_LINK + '\n<link rel="stylesheet" href="assets/search.css" />', p.name)
    old_input = '        <input type="search" id="searchInput" placeholder="Search CVE, product, vendor, keyword…" autocomplete="off" aria-label="Search alerts" />'
    new_input = ('        <input type="search" id="searchInput" placeholder="Search CVE, product, vendor, keyword…" autocomplete="off" aria-label="Search alerts" aria-autocomplete="list" aria-controls="dashSearchSuggest" aria-expanded="false" />\n'
                 '        <div class="search-suggest" id="dashSearchSuggest" role="listbox" hidden></div>')
    if "dashSearchSuggest" not in text:
        text = must_replace(text, old_input, new_input, p.name)
    if 'assets/search.js' not in text:
        text = must_replace(text, '<script src="assets/dashboard.js"></script>',
                            '<script src="assets/dashboard.js"></script>\n<script src="assets/search.js"></script>', p.name)
    p.write_text(text, encoding="utf-8")

    # 4. status.html: external script
    p = ROOT / "status.html"
    text = p.read_text(encoding="utf-8")
    start_marker = '<script src="assets/site.js"></script>\n<script>\n'
    if start_marker in text:
        text, js = move_inline_script(
            text, start_marker, '\n</script>\n</body>',
            '<script src="assets/site.js"></script>\n<script src="assets/status.js"></script>\n</body>'
        )
        (ROOT / "assets" / "status.js").write_text("/* VulnBeacon status page logic */\n" + js + "\n", encoding="utf-8")
    elif 'assets/status.js' not in text:
        raise SystemExit("status inline script not found")
    p.write_text(text, encoding="utf-8")

    # 5. Remove wording in styles and scripts
    p = ROOT / "assets" / "extras.css"
    text = p.read_text(encoding="utf-8")
    text = text.replace("/* VulnBeacon extras: clickable priority tiles and auto-generated threat briefs */",
                        "/* VulnBeacon extras: clickable priority tiles and threat briefs */", 1)
    p.write_text(text, encoding="utf-8")

    p = ROOT / "assets" / "blog.js"
    text = p.read_text(encoding="utf-8")
    text = text.replace("/* VulnBeacon auto-generated threat briefs: renders the homepage list and the blog page. */",
                        "/* VulnBeacon threat briefs: renders the homepage list and the blog page. */", 1)
    p.write_text(text, encoding="utf-8")

    p = ROOT / "scripts" / "build_blog.py"
    text = p.read_text(encoding="utf-8")
    text = text.replace("Build data/blog.json with auto-generated daily threat briefs (stdlib only).",
                        "Build data/blog.json with daily threat briefs (stdlib only).", 1)
    p.write_text(text, encoding="utf-8")

    # 6. Checks
    required = ["assets/search.js", "assets/search.css", "assets/home.js", "assets/status.js"]
    bad = [f"missing {f}" for f in required if not (ROOT / f).is_file()]
    for p in sorted(ROOT.glob("*.html")):
        text = p.read_text(encoding="utf-8")
        if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", text):
            bad.append(f"inline script in {p.name}")
        if re.search(r"\son[a-z]+\s*=\s*['\"]", text):
            bad.append(f"inline handler in {p.name}")
        if "Content-Security-Policy" not in text:
            bad.append(f"missing CSP in {p.name}")
    if bad:
        raise SystemExit("checks failed: " + "; ".join(bad))
    print("Site patch applied.")


if __name__ == "__main__":
    main()
