import pathlib

pages = ["dashboard", "blog", "contact", "docs", "methodology", "privacy", "security", "status", "terms"]

# Rename homepage file: index.html -> home.html
idx = pathlib.Path("index.html")
home = pathlib.Path("home.html")
if idx.exists() and not home.exists():
    idx.rename(home)
    print("renamed index.html -> home.html")

def clean(text):
    for pg in pages:
        text = text.replace(pg + ".html", pg)
    return text.replace("index.html", "home")

targets = list(pathlib.Path(".").glob("*.html")) + list(pathlib.Path("assets").glob("*.js")) + [pathlib.Path("sw.js")]
for p in targets:
    if p.name in ("index.html", "404.html"):
        continue
    t = p.read_text(encoding="utf-8")
    n = clean(t)
    if n != t:
        p.write_text(n, encoding="utf-8")
        print("updated", p)

m = pathlib.Path("manifest.webmanifest")
t = m.read_text(encoding="utf-8").replace("./dashboard.html", "./dashboard")
m.write_text(t, encoding="utf-8")

r = pathlib.Path("README.md")
t = r.read_text(encoding="utf-8").replace("| `index.html` |", "| `home.html` |")
r.write_text(t, encoding="utf-8")

page404 = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta name="robots" content="noindex" />
<meta http-equiv="refresh" content="0; url=/home" />
<title>VulnBeacon \u2014 Home</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060a13;color:#e9effa;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;text-align:center;padding:24px}a{color:#38bdf8}</style>
</head>
<body>
<p>Taking you to the <a href="/home">VulnBeacon home page</a>\u2026</p>
</body>
</html>
'''
pathlib.Path("404.html").write_text(page404, encoding="utf-8")
print("wrote 404.html")

for p in ["scripts/clean_urls.py", ".github/workflows/clean_urls.yml"]:
    fp = pathlib.Path(p)
    if fp.exists():
        fp.unlink()
        print("removed", p)
