# VulnBeacon — Live CVE Dashboard

Live dashboard for same-day exploited, critical and high-risk CVEs. Hosted on GitHub Pages.

## What it shows

- **P1 · Exploited** — CVEs in the CISA KEV catalog (actively exploited in the wild).
- **P2 · Critical** — CVSS 9.0+ or EPSS 50%+.
- **P3 · High risk** — CVSS 7.0–8.9 with concerning risk signals.
- Medium and low severity CVEs are filtered out.
- Search, source filter and expandable details (affected products, remediation, official links).
- Phone alerts: tap **Enable alerts** and allow notifications. Alerts fire while the page is open in the browser. For alerts when the browser is closed, use the Telegram bot.

## How it works

- `scripts/build_alerts.py` pulls CISA KEV, NVD API 2.0, GitHub Security Advisories and EPSS (FIRST), then writes `data/alerts.json`.
- `.github/workflows/update-data.yml` runs every 15 minutes and commits `data/alerts.json` only when the data changed.
- `index.html` is a static page. It reloads `data/alerts.json` every 2 minutes and shows a browser notification for each new P1/P2 CVE.

## Optional secrets

- `NVD_API_KEY` — higher NVD rate limits.
- No other secrets are needed. `GITHUB_TOKEN` is built in.

## Run locally

```bash
python3 scripts/build_alerts.py
python3 -m http.server 8000
```

Then open http://localhost:8000/
