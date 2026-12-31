# Cyber ToolKit news service

Collects security headlines, CVEs and official advisories, and publishes them as
JSON on GitHub Pages. The Cyber ToolKit app reads the files. No server, no
database, no accounts, no costs.

    sources -> aggregator (Python) -> data/*.json -> GitHub Pages -> app

## Sources

| Source | Address | Used |
| --- | --- | --- |
| The Hacker News | RSS (feeds.feedburner.com/TheHackersNews) | headline, excerpt up to 220 characters, link |
| KrebsOnSecurity | RSS (krebsonsecurity.com/feed/) | headline, excerpt up to 220 characters, link |
| NVD | CVE API 2.0 | description, CVSS, products, references |
| CISA | RSS of all advisories; KEV catalogue (JSON) | title, excerpt, CVE ids; "used in attacks" |
| CERT-In | public web pages (no RSS or API exists) | title, number, date, rating, CVE ids, link |

No pictures are used: no source gives permission for them. The Hacker News and
KrebsOnSecurity offer their feeds publicly but state no licence for reuse
(checked 31 December 2026). If one of them objects, remove it from `SOURCES` in
`aggregator/fetch_rss.py`.

### Sources that are not used

- **BleepingComputer**: the feed works, but the terms of use forbid
  redistribution without written permission and allow storage only for personal,
  non-commercial use. The app shows ads. Add it only with written permission.
- **CERT-In texts**: its copyright policy asks for permission by e-mail
  (webmaster@cert-in.org.in) before material is reproduced. Until then only the
  facts in the table are kept.

## Run it

    pip install -r requirements.txt
    python -m unittest
    python -m aggregator.generate_json news cves advisories

`NVD_API_KEY` (environment or GitHub Actions secret) is optional; without it the
collector keeps to the slower public limit. The key is never written to a file.

## Rules it keeps

- A source that fails never removes what was collected before.
- Only https addresses on the publisher's own site; plain text only; dates in UTC.
- Missing ratings stay missing. NVD has no titles: the first sentence of the
  description is shown, or CISA's name when the CVE is on the KEV list.
- NVD gets several hundred CVEs a day. Kept are up to 80 exploited, 160 high or
  critical and the 80 newest, from the last 45 days.
- Categories are found by keywords (`categorize.py`), so some will be wrong.

## Files

All files: `{"schema": 1, "updated_at": UTC time of the last success, "items": [...]}`, newest first.

- `news.json`: id, title, summary, url, source, published, categories, cves
- `cves.json`: id, title, description, score, severity, cvss, published, modified, products, exploited, action, references, url
- `advisories.json`: id, title, summary, url, source, published, severity, cves
- `status.json`: per source: ok, error, last_success

## GitHub

`.github/workflows/update.yml` runs every 30 minutes for headlines and every 2
hours for the rest; GitHub may start it late. By hand: Actions > Update security
news > Run workflow. Settings > Pages > Source must be "GitHub Actions". GitHub
switches schedules off after 60 days without activity in a repository; it sends
an e-mail first, and the button in the Actions tab turns them on again.
