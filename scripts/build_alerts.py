#!/usr/bin/env python3
"""Build data/alerts.json for the VulnBeacon dashboard (stdlib only).

Sources: CISA KEV, NVD API 2.0, GitHub Security Advisories, EPSS (FIRST).
Runs from GitHub Actions on a schedule; writes the file only when data changed.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_URL = "https://api.github.com/advisories"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="

DAYS = int(os.getenv("DASHBOARD_DAYS", "7") or 7)
OUT_FILE = os.getenv("OUT_FILE", "data/alerts.json")

RISK_RULES = [
    ("Remote Code Execution", r"remote code execution|\bRCE\b|arbitrary code execution|code execution"),
    ("Command Injection", r"(?:OS )?command injection|command execution|code injection|shell injection"),
    ("SQL Injection", r"SQL injection|\bSQLi\b"),
    ("Auth / Access Bypass", r"authentication bypass|auth(?:z)? bypass|authorization bypass|improper authentication|"
                             r"missing authentication|unauthenticated|pre-auth|broken access control"),
    ("Privilege Escalation", r"privilege escalation|elevation of privilege|root access|admin(?:istrator)? access"),
    ("SSRF", r"\bSSRF\b|server-side request forgery"),
    ("Deserialization", r"deserialization|object injection"),
    ("Path Traversal", r"path traversal|directory traversal|arbitrary file (?:upload|write|read|delete|overwrite)"),
    ("Memory Corruption", r"buffer overflow|heap overflow|stack overflow|out-of-bounds write|use-after-free|type confusion"),
    ("Zero-Day / Ransomware", r"zero[- ]day|0-day|wormable|ransomware"),
    ("XXE / Template Injection", r"\bXXE\b|XML external entity|template injection|\bSSTI\b"),
]
ACRONYMS = {"php", "sql", "api", "sdk", "cli", "pdf", "vpn", "os", "dns", "ssh", "tls", "ios"}


def fetch_json(url, headers=None, retries=3, timeout=45):
    hdrs = {"User-Agent": "VulnBeacon-Dashboard"}
    if headers:
        hdrs.update(headers)
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8-sig"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(3 * (attempt + 1))
                continue
            raise
        except Exception as e:  # noqa: BLE001 - network errors
            last = e
            if attempt < retries - 1:
                time.sleep(3 * (attempt + 1))
                continue
            raise
    raise last


def clip(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return (s[: n - 1] + "…") if len(s) > n else s


def parse_date(s):
    if not s:
        return None
    s = str(s).strip()
    for parser in (
        lambda x: datetime.fromisoformat(x.replace("Z", "+00:00")),
        lambda x: datetime.strptime(x[:10], "%Y-%m-%d"),
    ):
        try:
            d = parser(s)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
    return None


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def parse_vector(vector):
    parts = {}
    for token in str(vector or "").split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k.upper()] = v.upper()
    return parts


def classify(severity, score, vector, text, epss):
    sev = str(severity or "").strip().upper()
    if sev in ("LOW", "MEDIUM", "MODERATE"):
        return None
    vec = parse_vector(vector)
    if vec.get("AV") == "P" and epss < 0.3:
        return None

    reasons = []
    if epss >= 0.5:
        reasons.append(f"EPSS {epss * 100:.0f}% (very likely exploited)")
    elif epss >= 0.3:
        reasons.append(f"EPSS {epss * 100:.0f}% (elevated exploit chance)")
    for label, pattern in RISK_RULES:
        if len(reasons) >= 3:
            break
        if re.search(pattern, text or "", re.I):
            reasons.append(label)
    if vec.get("AV") == "N" and (vec.get("PR") == "N" or vec.get("UI") == "N"):
        reasons.append("Network-exploitable")

    if sev == "CRITICAL" or score >= 9.0 or epss >= 0.5:
        return 2, reasons[:4]
    if sev in ("HIGH", "IMPORTANT") or score >= 7.0:
        return 3, reasons[:4]
    return None


def extract_nvd_metric(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        ordered = sorted(arr, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        data = ordered[0].get("cvssData") or {}
        return (
            float(data.get("baseScore") or 0),
            str(data.get("baseSeverity") or "").upper(),
            str(data.get("vectorString") or ""),
        )
    return 0.0, "", ""


def extract_nvd_cwes(cve_obj):
    out = []
    for w in cve_obj.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value", "")
            if val.startswith("CWE-") and val not in out:
                out.append(val)
    return out


def prettify_name(raw):
    out = []
    for w in re.split(r"[_\-\s]+", str(raw or "").strip()):
        if not w:
            continue
        lw = w.lower()
        if lw in ACRONYMS:
            out.append(w.upper())
        elif any(ch.isupper() for ch in w):
            out.append(w)
        else:
            out.append(w.capitalize())
    return " ".join(out)


def cpe_range(match, ver):
    si = match.get("versionStartIncluding")
    se = match.get("versionStartExcluding")
    ei = match.get("versionEndIncluding")
    ee = match.get("versionEndExcluding")
    if ee and si:
        return f"{si} – < {ee}", ee
    if ee and se:
        return f"> {se} – < {ee}", ee
    if ee:
        return f"< {ee}", ee
    if ei and si:
        return f"{si} – {ei}", ""
    if ei:
        return f"≤ {ei}", ""
    if ver and ver not in ("*", "-"):
        return ver, ""
    return "", ""


def nvd_products_and_links(cve_obj, desc, cve_id):
    products, fixes, seen = [], [], set()
    for cfg in cve_obj.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable") is False:
                    continue
                bits = str(match.get("criteria") or "").split(":")
                if len(bits) < 6 or bits[0] != "cpe":
                    continue
                vendor = prettify_name(bits[3])
                product = prettify_name(bits[4])
                label = product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}"
                vr, fixed = cpe_range(match, bits[5])
                entry = f"{label} ({vr})" if vr else label
                if entry not in seen:
                    seen.add(entry)
                    products.append(clip(entry, 140))
                if fixed and len(fixes) < 3:
                    hint = f"Upgrade {label} to {fixed} or later"
                    if hint not in fixes:
                        fixes.append(hint)
                if len(products) >= 4:
                    break

    # Day-0 fallback when NVD has not attached CPEs yet.
    if not products and desc:
        m = re.search(
            r"\bin\s+([A-Z][\w.+-]*(?:\s+[A-Z0-9][\w.+-]*){0,3})"
            r"(?:\s+(?:before|prior to|through|up to|versions?\s+prior to|<|<=)\s+([\w.+-]+))?",
            desc,
        )
        if m:
            pname = re.sub(r"[.,;:]+$", "", m.group(1).strip())
            ver = re.sub(r"[.,;:]+$", "", (m.group(2) or "").strip())
            products.append(clip(f"{pname} (< {ver})" if ver else pname, 140))
            if ver:
                fixes.append(f"Upgrade {pname} to {ver} or later")

    links = [{"label": "NVD Details", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}]
    patch_url, adv_url = "", ""
    for r in cve_obj.get("references") or []:
        tags = {str(t).lower() for t in (r.get("tags") or [])}
        url = r.get("url", "")
        if not url:
            continue
        if not patch_url and "patch" in tags:
            patch_url = url
        elif not adv_url and "vendor advisory" in tags:
            adv_url = url
    if patch_url:
        links.append({"label": "Patch", "url": patch_url})
    if adv_url and adv_url != patch_url:
        links.append({"label": "Advisory", "url": adv_url})
    if len(links) == 1:
        first = next((r.get("url") for r in (cve_obj.get("references") or []) if r.get("url")), "")
        if first and first != links[0]["url"]:
            links.append({"label": "Reference", "url": first})

    action = " · ".join(fixes)
    if not action:
        action = ("Vendor patch available — apply the fix as soon as possible." if patch_url
                  else "Apply the vendor's latest security update or patched release.")
    if not patch_url:
        action += " If no patch exists, limit network exposure and enforce access controls."

    title = f"{re.sub(r'\\s*\\(.*?\\)', '', products[0])} vulnerability" if products else ""
    return products, action, links, title


def ghsa_metric(adv):
    sevs = adv.get("cvss_severities") or {}
    for key in ("cvss_v4", "cvss_v3"):
        obj = sevs.get(key) or {}
        if obj.get("score") is not None:
            return float(obj["score"]), obj.get("vector_string") or ""
    legacy = adv.get("cvss") or {}
    if legacy.get("score") is not None:
        return float(legacy["score"]), legacy.get("vector_string") or ""
    return 0.0, ""


def fetch_epss(cve_ids):
    scores = {}
    unique = sorted(set(cve_ids))
    for i in range(0, len(unique), 100):
        batch = unique[i:i + 100]
        try:
            data = fetch_json(EPSS_URL + ",".join(batch))
            for row in data.get("data", []):
                scores[row["cve"]] = float(row["epss"])
        except Exception as e:  # noqa: BLE001 - EPSS is optional
            print(f"EPSS unavailable: {e}")
            break
    return scores


def main():
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=DAYS)
    errors = []

    # ---- CISA KEV ----
    kev = {}
    kev_total = 0
    try:
        data = fetch_json(KEV_URL)
        vs = data.get("vulnerabilities") or []
        kev_total = len(vs)
        kev = {v["cveID"]: v for v in vs if v.get("cveID")}
    except Exception as e:  # noqa: BLE001
        errors.append(f"CISA KEV: {e}")

    # ---- NVD ----
    nvd_headers = {"apiKey": os.getenv("NVD_API_KEY", "").strip()} if os.getenv("NVD_API_KEY", "").strip() else {}
    nvd_vulns = {}
    for idx, sev in enumerate(("CRITICAL", "HIGH")):
        try:
            q = urllib.parse.urlencode({
                "pubStartDate": iso(cutoff),
                "pubEndDate": iso(now),
                "cvssV3Severity": sev,
                "resultsPerPage": 2000,
            })
            data = fetch_json(f"{NVD_URL}?{q}", headers=nvd_headers)
            for item in data.get("vulnerabilities") or []:
                c = item.get("cve") or {}
                if c.get("id"):
                    nvd_vulns[c["id"]] = c
        except Exception as e:  # noqa: BLE001
            errors.append(f"NVD {sev}: {e}")
        if idx == 0 and not nvd_headers:
            time.sleep(6)

    # ---- GitHub Security Advisories ----
    gh_headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if os.getenv("GH_TOKEN", "").strip():
        gh_headers["Authorization"] = f"Bearer {os.getenv('GH_TOKEN').strip()}"
    ghsa = []
    for sev in ("critical", "high"):
        try:
            q = urllib.parse.urlencode({
                "type": "reviewed",
                "severity": sev,
                "per_page": 100,
                "sort": "published",
                "direction": "desc",
            })
            arr = fetch_json(f"{GHSA_URL}?{q}", headers=gh_headers)
            for a in arr if isinstance(arr, list) else []:
                if a.get("withdrawn_at"):
                    continue
                pub = parse_date(a.get("published_at"))
                if pub and pub < cutoff:
                    continue
                ghsa.append(a)
        except Exception as e:  # noqa: BLE001
            errors.append(f"GitHub Advisories {sev}: {e}")

    # ---- Normalize ----
    entries = {}

    def put_if_absent(key, entry):
        cur = entries.get(key)
        if cur is None or entry["level"] < cur["level"]:
            entries[key] = entry

    kev_in_window = set()
    for v in kev.values():
        added = parse_date(v.get("dateAdded"))
        if not added or added < cutoff:
            continue
        cve_id = v["cveID"]
        kev_in_window.add(cve_id)
        put_if_absent(cve_id, {
            "id": cve_id,
            "cve": cve_id,
            "level": 1,
            "source": "CISA KEV",
            "title": clip(v.get("vulnerabilityName") or cve_id, 160),
            "severity": "ACTIVELY EXPLOITED",
            "score": 0,
            "epss": 0,
            "published": iso(added),
            "products": [clip(f"{v.get('vendorProject') or ''} {v.get('product') or ''}".strip(), 140)],
            "summary": clip(v.get("shortDescription") or "", 700),
            "action": " · ".join(x for x in (
                v.get("requiredAction"),
                f"CISA remediation due: {v['dueDate']}" if v.get("dueDate") else "",
            ) if x),
            "reasons": ["Actively exploited in the wild"] + (
                ["Used in ransomware campaigns"] if v.get("knownRansomwareCampaignUse") == "Known" else []
            ),
            "links": [
                {"label": "NVD Details", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"},
                {"label": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            ],
            "kev": True,
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
        })

    for cve_id, c in nvd_vulns.items():
        if cve_id in kev_in_window:
            continue
        descs = c.get("descriptions") or []
        desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        if not desc and descs:
            desc = descs[0].get("value", "")
        score, sev, vector = extract_nvd_metric(c.get("metrics") or {})
        cwes = extract_nvd_cwes(c)
        products, action, links, title_base = nvd_products_and_links(c, desc, cve_id)
        cls = classify(sev, score, vector, desc, 0.0)
        if not cls:
            continue
        level, reasons = cls
        pub = parse_date(c.get("published")) or now
        put_if_absent(cve_id, {
            "id": cve_id,
            "cve": cve_id,
            "level": level,
            "source": "NVD",
            "title": title_base or clip(desc, 110) or "NVD advisory",
            "severity": (sev or "UNSCORED") + (f" · CVSS {score:.1f}" if score else ""),
            "score": score,
            "epss": 0,
            "published": iso(pub),
            "products": products,
            "summary": clip(desc, 700),
            "action": action,
            "reasons": (reasons + cwes[:2])[:4],
            "links": links,
            "kev": False,
            "ransomware": False,
        })

    for a in ghsa:
        cve = a.get("cve_id") or ""
        key = cve or a.get("ghsa_id")
        if not key or (cve and cve in kev_in_window) or key in entries:
            continue
        score, vector = ghsa_metric(a)
        text = f"{a.get('summary') or ''} {a.get('description') or ''}"
        cls = classify(a.get("severity"), score, vector, text, 0.0)
        if not cls:
            continue
        level, reasons = cls
        products, fixes = [], []
        for v in (a.get("vulnerabilities") or [])[:4]:
            pkg = v.get("package") or {}
            name = pkg.get("name") or ""
            if not name:
                continue
            eco = pkg.get("ecosystem") or ""
            vr = v.get("vulnerable_version_range") or ""
            products.append(clip(f"{eco + ': ' if eco else ''}{name}{f' ({vr})' if vr else ''}", 140))
            if v.get("first_patched_version"):
                fixes.append(f"Upgrade {name} to {v['first_patched_version']} or later")
        pub = parse_date(a.get("published_at")) or now
        put_if_absent(key, {
            "id": key,
            "cve": cve or a.get("ghsa_id"),
            "level": level,
            "source": "GitHub Advisories",
            "title": clip(a.get("summary") or a.get("ghsa_id"), 160),
            "severity": (a.get("severity") or "HIGH") + (f" · CVSS {score:.1f}" if score else ""),
            "score": score,
            "epss": 0,
            "published": iso(pub),
            "products": products,
            "summary": clip(re.sub(r"[#*_`>]", " ", a.get("description") or ""), 700),
            "action": " · ".join(fixes) or "No patched version published yet — restrict exposure or disable the affected feature.",
            "reasons": reasons,
            "links": [{"label": "GitHub Advisory", "url": a.get("html_url") or ""}] + (
                [{"label": "NVD Details", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}] if cve else []
            ),
            "kev": False,
            "ransomware": False,
        })

    # ---- EPSS enrichment ----
    cve_ids = [e["id"] for e in entries.values() if re.match(r"^CVE-\d{4}-\d+", e["id"])]
    if cve_ids:
        scores = fetch_epss(cve_ids)
        for e in entries.values():
            epss = scores.get(e["id"])
            if epss is None:
                continue
            e["epss"] = epss
            if e["level"] > 1:
                cls = classify("CRITICAL" if e["level"] == 2 else "HIGH", e["score"], "", e["summary"], epss)
                if cls and cls[0] < e["level"]:
                    e["level"] = cls[0]
                    if not any(r.startswith("EPSS") for r in e["reasons"]):
                        e["reasons"].insert(0, f"EPSS {epss * 100:.0f}%")
                if epss >= 0.5:
                    e["level"] = 2

    alerts = sorted(
        entries.values(),
        key=lambda a: (a["level"], 0 if (a["level"] == 1 and a.get("kev")) else 1, -parse_date(a["published"]).timestamp()),
    )

    week_ago = now - timedelta(days=7)
    kev_week = sum(1 for v in kev.values() if (parse_date(v.get("dateAdded")) or now) >= week_ago)

    stats = {
        "kevTotal": kev_total,
        "kevThisWeek": kev_week,
        "p1": sum(1 for a in alerts if a["level"] == 1),
        "p2": sum(1 for a in alerts if a["level"] == 2),
        "p3": sum(1 for a in alerts if a["level"] == 3),
        "critical": sum(1 for a in alerts if a["level"] == 2),
    }

    previous = None
    try:
        with open(OUT_FILE, "r", encoding="utf-8") as fh:
            previous = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    if previous and previous.get("alerts") == alerts and previous.get("stats") == stats and previous.get("days") == DAYS:
        print(f"No change: {len(alerts)} alerts")
        return

    payload = {
        "generatedAt": iso(now),
        "days": DAYS,
        "stats": stats,
        "errors": errors,
        "alerts": alerts,
    }
    os.makedirs(os.path.dirname(OUT_FILE) or ".", exist_ok=True)
    with open(OUT_FILE, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"Wrote {OUT_FILE}: {len(alerts)} alerts (P1 {stats['p1']}, P2 {stats['p2']}, P3 {stats['p3']}) errors={len(errors)}")
    for e in errors:
        print("  warning:", e)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("build failed:", exc, file=sys.stderr)
        sys.exit(1)
