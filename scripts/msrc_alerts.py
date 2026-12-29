#!/usr/bin/env python3
"""Add recently revised Microsoft MSRC CVEs to data/alerts.json (stdlib only).

Runs after build_alerts.py. The Telegram bot watches Microsoft MSRC; this step
brings the same source into the dashboard, limited to the dashboard window,
so MSRC alerts also show up in dashboard search.
"""
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

ALERTS_FILE = os.getenv("ALERTS_FILE", "data/alerts.json")
MSRC_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
DAYS = int(os.getenv("DASHBOARD_DAYS", "30") or 30)

RISK_RULES = [
    ("Remote Code Execution", r"remote code execution|\bRCE\b|arbitrary code execution|code execution"),
    ("Auth / Access Bypass", r"authentication bypass|auth(?:z)? bypass|authorization bypass|improper authentication|"
                             r"missing authentication|unauthenticated|pre-auth|broken access control"),
    ("Privilege Escalation", r"privilege escalation|elevation of privilege|root access|admin(?:istrator)? access"),
    ("SQL Injection", r"SQL injection|\bSQLi\b"),
    ("Path Traversal", r"path traversal|directory traversal|arbitrary file (?:upload|write|read|delete|overwrite)"),
    ("Memory Corruption", r"buffer overflow|heap overflow|stack overflow|out-of-bounds write|use-after-free|type confusion"),
    ("XXE / Template Injection", r"\bXXE\b|XML external entity|template injection|\bSSTI\b"),
    ("Zero-Day / Ransomware", r"zero[- ]day|0-day|wormable|ransomware"),
]


def clip(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return (s[: n - 1] + "…") if len(s) > n else s


def parse_date(s):
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_json(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "VulnBeacon-Dashboard", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8-sig"))


def fetch_msrc(cutoff):
    """Fetch all MSRC rows revised since the cutoff (the API pages at 500 rows)."""
    q = urllib.parse.urlencode({"$filter": "latestRevisionDate ge " + cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")})
    url = MSRC_URL + "?" + q
    rows, pages = [], 0
    while url and pages < 80:
        data = fetch_json(url)
        rows.extend(data.get("value") or [])
        url = data.get("@odata.nextLink")
        pages += 1
    return rows


def risk_level(score, vector, text):
    if score <= 0:
        return None, []
    vec = {}
    for tok in (vector or "").split("/"):
        if ":" in tok:
            k, v = tok.split(":", 1)
            vec[k.upper()] = v.upper()
    reasons = []
    if vec.get("AV") == "N":
        bits = ["Network-exploitable"]
        if vec.get("PR") == "N":
            bits.append("Unauthenticated")
        if vec.get("UI") == "N":
            bits.append("No user interaction")
        hi = any(vec.get(k) == "H" for k in ("C", "I", "A", "VC", "VI", "VA", "SC", "SI", "SA"))
        if (vec.get("PR") == "N" or vec.get("UI") == "N") and hi:
            reasons.append(" · ".join(bits))
    for label, pat in RISK_RULES:
        if len(reasons) >= 4:
            break
        if re.search(pat, text or "", re.I):
            reasons.append(label)
    if score >= 9.0:
        if not reasons:
            reasons.append("Critical severity")
        return 2, reasons[:4]
    if score >= 7.0 and reasons:
        return 3, reasons[:4]
    return None, []


def main():
    with open(ALERTS_FILE, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    alerts = data.get("alerts") or []
    stats = data.get("stats") or {}
    errors = list(data.get("errors") or [])
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=DAYS)

    rows = []
    try:
        rows = fetch_msrc(cutoff)
    except Exception as exc:  # noqa: BLE001 - keep the site alive if MSRC is slow
        errors.append(f"Microsoft MSRC: {exc}")

    by_id = {}
    for a in alerts:
        if a.get("id"):
            by_id[a["id"].upper()] = a

    added = []
    for row in rows:
        cve = str(row.get("cveNumber") or "").strip().upper()
        if not re.match(r"^CVE-\d{4}-\d+$", cve):
            continue
        score = float(row.get("baseScore") or 0)
        vector = str(row.get("vectorString") or "")
        title = clip(str(row.get("cveTitle") or cve), 160)
        level, reasons = risk_level(score, vector, title)
        if not level:
            continue
        # Mariner (Azure Linux) carries many third-party package CVEs; keep only
        # its critical ones so the dashboard stays readable.
        if level == 3 and str(row.get("tag") or "").strip().lower() == "mariner":
            continue
        cur = by_id.get(cve)
        if cur is not None and int(cur.get("level") or 9) <= level:
            continue
        revised = parse_date(row.get("latestRevisionDate")) or now
        entry = {
            "id": cve,
            "cve": cve,
            "level": level,
            "source": "Microsoft MSRC",
            "title": title,
            "severity": ("CRITICAL" if score >= 9 else "HIGH") + f" · CVSS {score:.1f}",
            "score": score,
            "epss": 0,
            "published": iso(revised),
            "products": ["Microsoft products (see MSRC advisory)"],
            "summary": clip(title, 700),
            "action": "Install the Microsoft security update for the affected products. See the MSRC advisory for affected products, fixed builds and workarounds.",
            "reasons": reasons,
            "links": [
                {"label": "MSRC Advisory", "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"},
                {"label": "NVD Details", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"},
            ],
            "kev": False,
            "ransomware": False,
        }
        by_id[cve] = entry
        added.append(cve)

    if not added and errors == list(data.get("errors") or []):
        print(f"No MSRC change: {len(rows)} rows in window")
        return

    # EPSS for new MSRC CVEs
    if added:
        scores = {}
        try:
            for i in range(0, len(added), 100):
                epss_data = fetch_json(EPSS_URL + ",".join(added[i:i + 100]))
                for r in epss_data.get("data", []):
                    scores[r["cve"]] = float(r["epss"])
        except Exception as exc:  # noqa: BLE001 - EPSS is optional
            print(f"EPSS unavailable: {exc}")
        for cve in added:
            e = by_id[cve]
            val = scores.get(cve)
            if val is None:
                continue
            e["epss"] = val
            if val >= 0.5:
                e["level"] = 2
                if not any(str(r).startswith("EPSS") for r in e["reasons"]):
                    e["reasons"].insert(0, f"EPSS {val * 100:.0f}%")

    def sort_key(a):
        pub = parse_date(a.get("published"))
        return (a.get("level", 9), 0 if (a.get("level") == 1 and a.get("kev")) else 1,
                -(pub.timestamp() if pub else 0))

    alerts = sorted(by_id.values(), key=sort_key)
    stats = dict(stats)
    stats["p1"] = sum(1 for a in alerts if a.get("level") == 1)
    stats["p2"] = sum(1 for a in alerts if a.get("level") == 2)
    stats["p3"] = sum(1 for a in alerts if a.get("level") == 3)

    data["alerts"] = alerts
    data["stats"] = stats
    data["errors"] = errors
    with open(ALERTS_FILE, "w", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"MSRC: added/updated {len(added)} entries, {len(rows)} rows in {DAYS}-day window (P1 {stats['p1']}, P2 {stats['p2']}, P3 {stats['p3']})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("msrc_alerts failed:", exc, file=sys.stderr)
        sys.exit(1)
