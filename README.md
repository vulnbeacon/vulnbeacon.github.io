# VulnBeacon — Live CVE & Exploited Vulnerability Dashboard

Live vulnerability intelligence for teams that need to act on exploited and critical CVEs first. Static site hosted on GitHub Pages.

**Live site:** https://vulnbeacon.github.io/

## Pages

| Page | Purpose |
| --- | --- |
| `home.html` | Product landing page with a live threat snapshot |
| `dashboard.html` | Live prioritized CVE dashboard with search, filters, sort, CSV export and browser alerts |
| `methodology.html` | Scope, data sources, P1/P2/P3 rules, deduplication, suggested workflow and limitations |
| `docs.html` | Usage guide, alert setup, JSON feed schema, automation and self-hosting steps |
| `contact.html` | Report form (sends by email) and Telegram channel |
| `status.html` | Live data health, freshness and source counts |
| `privacy.html`, `terms.html`, `security.html` | Legal and trust pages |

## What the dashboard shows

- **P1 · Exploited** — CVEs added to the CISA KEV catalog in the last 7 days.
- **P2 · Critical** — CVSS 9.0+ or EPSS 50%+.
- **P3 · High risk** — CVSS 7.0–8.9 after excluding low/medium and local-only issues.
- CVSS, EPSS, KEV and ransomware flags, risk signals, CWE class, affected products with version ranges, remediation guidance and official links.
- Search, source filter, priority chips, quick filters, sorting, CSV export and deep links (`?level=1`, `?cve=CVE-...`).
- Phone alerts: browser notifications while the page is open (P1/P2 only), plus a Telegram channel for closed browsers.

## How it works

- `scripts/build_alerts.py` (stdlib only) pulls CISA KEV, NVD API 2.0, GitHub Security Advisories and FIRST EPSS, then writes `data/alerts.json`.
- `.github/workflows/update-data.yml` runs every 15 minutes, on pushes that change the script or workflow, and on manual dispatch. It commits `data/alerts.json` only when the data changed.
- The front end is static: `assets/site.css`, `assets/site.js`, `assets/dashboard.js`, plus `sw.js`, `manifest.webmanifest` and `icon.svg`.
- `data/alerts.json` is rewritten only when the alert set or statistics change; `generatedAt` is the time of that last change.

## Priority model (short)

1. **P1** — KEV entry added within the last 7 days. Required action and CISA due date are included.
2. **P2** — `CRITICAL` severity, CVSS >= 9.0, or EPSS >= 0.5. P3 alerts are promoted to P2 when EPSS >= 0.5.
3. **P3** — `HIGH` / `IMPORTANT` severity or CVSS 7.0–8.9.
4. Low/medium findings and NVD entries with `AV:P` and EPSS < 0.3 are excluded.
5. One alert per CVE; a KEV entry in the window wins over NVD/GitHub records.

Full details are on the Methodology page.

## Optional configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `NVD_API_KEY` | empty | NVD API key to raise rate limits (repository secret) |
| `GH_TOKEN` | empty | Token for GitHub Advisories API; the workflow passes the built-in token |
| `DASHBOARD_DAYS` | `7` | Rolling window in days |
| `OUT_FILE` | `data/alerts.json` | Output path |

## Local preview

```sh
python3 -m http.server 3000 --bind 0.0.0.0
# open http://localhost:3000/
```

## Self-hosting

1. Create a public repository (GitHub Pages on the free plan requires public repos) and copy all site files.
2. Enable Pages from the `main` branch, root folder, with HTTPS.
3. Allow workflow write access under Settings → Actions → General → Workflow permissions.
4. Run the data workflow once from the Actions tab.
5. Customize the text, `icon.svg`, colours in `assets/site.css` and contact links in the HTML pages. For a root URL like `name.github.io`, name the repository `name.github.io`.

## Contact

Built and maintained by **Suresh Mahto**.

- Report form: https://vulnbeacon.github.io/contact (sends to suresh.vm@zohomail.in through Web3Forms; set the `access_key` in `contact.html`)
- Telegram alerts: https://t.me/+zHl-8EAw_MtlNTM9

Vulnerability data comes from public sources (CISA KEV, NVD, GitHub Advisories, FIRST EPSS) and is provided as an informational aid. VulnBeacon is not affiliated with CISA, NIST, GitHub or FIRST.
