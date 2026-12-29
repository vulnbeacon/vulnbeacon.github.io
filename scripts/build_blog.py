#!/usr/bin/env python3
"""Build data/blog.json with daily briefs, CVE deep dives and security news (stdlib only).

Reads data/alerts.json and the public feeds of BleepingComputer and The Hacker News.
Runs after build_alerts.py in GitHub Actions.
"""
import hashlib
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

IN_FILE = os.getenv("ALERTS_FILE", "data/alerts.json")
OUT_FILE = os.getenv("BLOG_FILE", "data/blog.json")
KEEP_BRIEFS = int(os.getenv("BLOG_KEEP_POSTS", "30") or 30)
KEEP_NEWS = int(os.getenv("BLOG_KEEP_NEWS", "50") or 50)
KEEP_CVE = int(os.getenv("BLOG_KEEP_CVE", "60") or 60)
NEWS_DAYS = int(os.getenv("BLOG_NEWS_DAYS", "14") or 14)
NEWS_PER_FEED = int(os.getenv("BLOG_NEWS_PER_FEED", "10") or 10)
CVE_DIVES = int(os.getenv("BLOG_CVE_DIVES", "10") or 10)

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

FEEDS = (
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://thehackernews.com/feeds/posts/default"),
)

NEWS_KEYWORDS = re.compile(
    r"\b(vulnerabilit(?:y|ies)|zero[- ]day|0-day|cve-\d{4}-\d+|exploit(?:ed|s|ing)?|flaw|"
    r"patch(?:ed|es)?|security update|ransomware|backdoor|malware|breach|hijack(?:ed|s|ing)?|"
    r"attack(?:s|ed|ers?)?|hack(?:ed|ing|ers?)?|compromis(?:e|ed)|data leak|"
    r"cisa|kev|auth(?:entication)? bypass|privilege escalation|sql injection|"
    r"remote code execution|rce|spyware|trojan|botnet|phishing|signing keys?)\b",
    re.I,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def clip(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return (s[: n - 1] + "…") if len(s) > n else s


def clean_html(s):
    s = html.unescape(str(s or ""))
    s = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", s, flags=re.I | re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(r"\s*The post .*? appeared first on .*?\.\s*$", "", s)
    s = re.sub(r"\s*\[\s*(?:\.\.\.|…)\s*\]\s*$", "", s)
    return s.strip()


def excerpt(s, n=240):
    s = clip(s, 4000)
    if len(s) <= n:
        return s
    cut = s[:n]
    m = re.search(r"^(.*[.!?])\s", cut)
    if m and len(m.group(1)) >= 80:
        return m.group(1)
    return cut.rsplit(" ", 1)[0].rstrip(",;:- ") + "…"


def parse_date(s):
    if not s:
        return None
    s = str(s).strip()
    try:
        d = parsedate_to_datetime(s)
        if d is not None:
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch(url, timeout=30, retries=2):
    last = None
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; VulnBeaconBlog/1.0; +https://vulnbeacon.github.io)",
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*",
    }
    for _ in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001 - network errors
            last = exc
    raise last


def local(tag):
    return str(tag).rsplit("}", 1)[-1]


def child_text(el, names):
    for ch in el:
        if local(ch.tag) in names:
            txt = "".join(ch.itertext()).strip()
            if txt:
                return txt
    return ""


def child_link(el):
    for ch in el:
        if local(ch.tag) != "link":
            continue
        href = ch.get("href")
        if href and ch.get("rel") in (None, "alternate"):
            return href
        txt = (ch.text or "").strip()
        if txt.startswith("http"):
            return txt
    return ""


def parse_feed(raw):
    root = ET.fromstring(raw)
    items = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        items.append({
            "title": child_text(el, ("title",)),
            "link": child_link(el),
            "date": child_text(el, ("pubDate", "published", "updated", "date")),
            "desc": child_text(el, ("description", "summary", "content", "encoded")),
        })
    return items


def collect_news(now, errors):
    fresh = []
    for source, url in FEEDS:
        try:
            items = parse_feed(fetch(url))
        except Exception as exc:  # noqa: BLE001 - keep the blog alive if a feed is down
            errors.append(f"{source} feed: {exc}")
            continue
        added = 0
        for it in items:
            if added >= NEWS_PER_FEED:
                break
            title = clean_html(it["title"])
            link = (it["link"] or "").strip()
            if not title or not link.startswith("http"):
                continue
            pub = parse_date(it["date"]) or now
            if pub < now - timedelta(days=NEWS_DAYS):
                continue
            desc = clean_html(it["desc"])
            if not NEWS_KEYWORDS.search(title + " " + desc):
                continue
            cves = sorted({c.upper() for c in CVE_RE.findall(title + " " + desc)})
            fresh.append({
                "id": "news-" + hashlib.sha1(link.encode("utf-8")).hexdigest()[:10],
                "type": "news",
                "title": clip(title, 180),
                "source": source,
                "sourceUrl": link,
                "date": iso(pub),
                "summary": excerpt(desc, 240) or ("Read the full report at " + source + "."),
                "cves": cves,
                "note": "Short summary from the public feed of " + source + ". Read the full article at the source.",
            })
            added += 1
    fresh.sort(key=lambda p: p.get("date", ""), reverse=True)
    return fresh


def cvss_word(score):
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def pct(v):
    return f"{float(v or 0) * 100:.0f}%"


def pick_alerts(alerts, limit):
    p1 = [a for a in alerts if a.get("level") == 1]
    p1.sort(key=lambda a: a.get("published") or "", reverse=True)
    p2 = [a for a in alerts if a.get("level") == 2]
    p2.sort(key=lambda a: (-(a.get("epss") or 0), -(a.get("score") or 0), a.get("published") or ""))
    out, seen = [], set()
    for a in p1 + p2:
        cve = (a.get("cve") or a.get("id") or "").upper()
        if not cve or cve in seen:
            continue
        seen.add(cve)
        out.append(a)
        if len(out) >= limit:
            break
    return out


def build_cve_post(a, coverage, generated_at):
    cve = (a.get("cve") or a.get("id") or "").strip()
    score = float(a.get("score") or 0)
    epss = float(a.get("epss") or 0)
    kev = bool(a.get("kev"))
    ransom = bool(a.get("ransomware"))
    products = [p for p in (a.get("products") or []) if p][:6]
    links = [l for l in (a.get("links") or []) if l.get("url")]
    summary = clean_html(a.get("summary") or "")
    title = clean_html(a.get("title") or cve)
    published = a.get("published") or generated_at

    overview = []
    if summary:
        overview.append(summary)
    bits = []
    if kev:
        bits.append(f"{cve} is in the CISA Known Exploited Vulnerabilities (KEV) catalog. Attackers have used it in real attacks, not only in theory.")
    else:
        bits.append(f"{cve} is not in the CISA KEV catalog at the time of this build. It is tracked because its severity or exploitation chance is high.")
    if ransom:
        bits.append("CISA also marks it as used in ransomware campaigns.")
    if score:
        bits.append(f"CVSS base score {score:.1f} ({cvss_word(score)}).")
    if epss:
        bits.append(f"FIRST EPSS gives it a {pct(epss)} chance of exploitation in the next 30 days.")
    overview.append(" ".join(bits))
    reasons = a.get("reasons") or []
    if reasons:
        overview.append("Risk signals: " + ", ".join(str(r) for r in reasons) + ".")

    timeline = [{"date": published, "label": ("Added to CISA KEV" if kev else "Published by " + (a.get("source") or "source"))}]

    sources, seen = [], set()

    def add(label, url):
        if url and url not in seen:
            seen.add(url)
            sources.append({"label": label, "url": url})

    for l in links:
        add(l.get("label") or "Reference", l.get("url"))
    if cve.startswith("CVE-"):
        add("NVD Details", "https://nvd.nist.gov/vuln/detail/" + cve)
        add("EPSS (FIRST)", "https://www.first.org/epss/")
    add("CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    for n in coverage:
        add((n.get("source") or "News") + " coverage", n.get("sourceUrl"))

    return {
        "id": "cve-" + cve.lower(),
        "type": "cve",
        "cve": cve,
        "title": title,
        "date": published,
        "updatedAt": generated_at,
        "level": a.get("level"),
        "score": round(score, 1),
        "epss": epss,
        "kev": kev,
        "ransomware": ransom,
        "origin": a.get("source") or "",
        "overview": overview,
        "products": products,
        "action": clean_html(a.get("action") or ""),
        "timeline": timeline,
        "sources": sources,
        "coverage": coverage,
        "note": "Built automatically from public data (CISA KEV, NVD, GitHub Advisories, FIRST EPSS). Confirm details in the linked sources before you act.",
    }


def slim(a):
    products = [p for p in (a.get("products") or []) if p][:2]
    return {
        "id": a.get("id", ""),
        "cve": a.get("cve") or a.get("id", ""),
        "title": a.get("title", ""),
        "score": a.get("score", 0),
        "epss": a.get("epss", 0),
        "ransomware": bool(a.get("ransomware")),
        "products": products,
    }


def build_brief(alerts, stats, generated_at, now):
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    day_key = day_start.strftime("%Y-%m-%d")
    date_label = f"{day_start.day} {MONTHS[day_start.month - 1]} {day_start.year}"

    p1 = [a for a in alerts if a.get("level") == 1][:5]
    p2_all = [a for a in alerts if a.get("level") == 2]
    p2_all.sort(key=lambda a: (-(a.get("epss") or 0), -(a.get("score") or 0)))
    p2 = p2_all[:5]
    ransomware = [a for a in alerts if a.get("ransomware")][:5]

    p1_count = stats.get("p1", sum(1 for a in alerts if a.get("level") == 1))
    p2_count = stats.get("p2", sum(1 for a in alerts if a.get("level") == 2))
    p3_count = stats.get("p3", sum(1 for a in alerts if a.get("level") == 3))
    kev_week = stats.get("kevThisWeek")

    summary = (
        f"Today's live feed has {p1_count} P1 (actively exploited), {p2_count} P2 (critical) "
        f"and {p3_count} P3 (high risk) alerts."
    )
    if kev_week is not None:
        summary += f" {kev_week} CVEs joined the CISA KEV catalog in the last 7 days."

    return {
        "id": f"brief-{day_key}",
        "type": "brief",
        "title": f"Daily threat brief — {date_label}",
        "date": day_start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "updatedAt": generated_at,
        "summary": summary,
        "stats": {
            "p1": p1_count,
            "p2": p2_count,
            "p3": p3_count,
            "kevThisWeek": kev_week,
            "kevTotal": stats.get("kevTotal"),
        },
        "exploited": [slim(a) for a in p1],
        "critical": [slim(a) for a in p2],
        "ransomware": [slim(a) for a in ransomware],
        "note": (
            "Built from the VulnBeacon live feed (CISA KEV, NVD, GitHub Advisories, FIRST EPSS). "
            "This is not manual analysis. Confirm details in the linked sources before you act."
        ),
    }


def main():
    with open(IN_FILE, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    alerts = data.get("alerts") or []
    stats = data.get("stats") or {}
    now = datetime.now(timezone.utc)
    generated_at = data.get("generatedAt") or iso(now)
    errors = []

    previous = None
    try:
        with open(OUT_FILE, "r", encoding="utf-8") as fh:
            previous = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    prev_posts = [p for p in ((previous or {}).get("posts") or []) if isinstance(p, dict) and p.get("id")]

    # ---- Daily brief (today) ----
    brief_by_id = {p["id"]: p for p in prev_posts if p.get("type") in (None, "", "brief")}
    brief = build_brief(alerts, stats, generated_at, now)
    brief_by_id[brief["id"]] = brief
    brief_posts = sorted(brief_by_id.values(), key=lambda p: p.get("date", ""), reverse=True)[:KEEP_BRIEFS]

    # ---- News from public feeds ----
    fresh_news = collect_news(now, errors)
    news_by_id = {p["id"]: p for p in prev_posts if p.get("type") == "news"}
    for p in fresh_news:
        news_by_id[p["id"]] = p
    news_posts = sorted(news_by_id.values(), key=lambda p: p.get("date", ""), reverse=True)[:KEEP_NEWS]

    # ---- Attach CVE facts from the live feed to news posts ----
    alert_by_cve = {}
    for a in alerts:
        key = (a.get("cve") or a.get("id") or "").upper()
        if key:
            alert_by_cve.setdefault(key, a)
    for p in news_posts:
        refs = []
        for cve in (p.get("cves") or []):
            a = alert_by_cve.get(cve.upper())
            if not a:
                continue
            refs.append({
                "cve": cve.upper(),
                "title": clean_html(a.get("title") or ""),
                "score": round(float(a.get("score") or 0), 1),
                "epss": float(a.get("epss") or 0),
                "kev": bool(a.get("kev")),
                "ransomware": bool(a.get("ransomware")),
                "level": a.get("level"),
                "products": [x for x in (a.get("products") or []) if x][:3],
                "action": clean_html(a.get("action") or ""),
            })
        p["cveRefs"] = refs

    # ---- CVE deep dives ----
    coverage = {}
    for p in news_posts:
        for cve in (p.get("cves") or []):
            coverage.setdefault(cve.upper(), []).append({
                "title": p.get("title") or "",
                "source": p.get("source") or "",
                "sourceUrl": p.get("sourceUrl") or "",
                "date": p.get("date") or "",
            })

    cve_by_id = {p["id"]: p for p in prev_posts if p.get("type") == "cve"}
    for alert in pick_alerts(alerts, CVE_DIVES):
        cve = (alert.get("cve") or alert.get("id") or "").upper()
        post = build_cve_post(alert, coverage.get(cve, [])[:5], generated_at)
        cve_by_id[post["id"]] = post
    cve_posts = sorted(cve_by_id.values(), key=lambda p: p.get("date", ""), reverse=True)[:KEEP_CVE]

    posts = brief_posts + news_posts + cve_posts
    posts.sort(key=lambda p: p.get("date", ""), reverse=True)

    if previous and previous.get("posts") == posts:
        print(f"No blog change: {len(posts)} posts")
        return

    payload = {"generatedAt": iso(now), "errors": errors, "posts": posts}
    os.makedirs(os.path.dirname(OUT_FILE) or ".", exist_ok=True)
    with open(OUT_FILE, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"Wrote {OUT_FILE}: {len(posts)} posts ({len(news_posts)} news, {len(cve_posts)} cve, {len(brief_posts)} briefs) errors={len(errors)}")
    for e in errors:
        print("  warning:", e)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("build_blog failed:", exc, file=sys.stderr)
        sys.exit(1)
