#!/usr/bin/env python3
"""Build data/blog.json with daily threat briefs (stdlib only).

Reads data/alerts.json and writes one brief per UTC day. Runs after
build_alerts.py in GitHub Actions. The brief for the current day is refreshed
as new data arrives; older briefs are kept as history.
"""
import json
import os
import sys
from datetime import datetime, timezone

IN_FILE = os.getenv("ALERTS_FILE", "data/alerts.json")
OUT_FILE = os.getenv("BLOG_FILE", "data/blog.json")
KEEP_POSTS = int(os.getenv("BLOG_KEEP_POSTS", "30") or 30)
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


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


def main():
    with open(IN_FILE, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    alerts = data.get("alerts") or []
    stats = data.get("stats") or {}
    generated_at = data.get("generatedAt") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    now = datetime.now(timezone.utc)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    day_key = day_start.strftime("%Y-%m-%d")
    post_id = f"brief-{day_key}"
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

    post = {
        "id": post_id,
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

    previous = None
    try:
        with open(OUT_FILE, "r", encoding="utf-8") as fh:
            previous = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    posts = [p for p in ((previous or {}).get("posts") or []) if p.get("id") != post_id]
    posts.append(post)
    posts.sort(key=lambda p: p.get("date", ""), reverse=True)
    posts = posts[:KEEP_POSTS]

    if previous and previous.get("posts") == posts:
        print(f"No blog change: {len(posts)} briefs")
        return

    payload = {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "posts": posts,
    }
    os.makedirs(os.path.dirname(OUT_FILE) or ".", exist_ok=True)
    with open(OUT_FILE, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"Wrote {OUT_FILE}: {len(posts)} briefs (latest {post_id})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("build_blog failed:", exc, file=sys.stderr)
        sys.exit(1)
