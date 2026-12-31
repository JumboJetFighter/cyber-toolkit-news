"""Recent CVEs from the official NVD API 2.0, and CISA's list of exploited ones.

NVD receives several hundred CVEs a day, too many to read on a phone. Kept are:
every recent CVE on CISA's KEV list, the newest with a high or critical score,
and the newest of any kind (often still without a score).
"""
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from .net import FetchError, fetch
from .normalize import excerpt, plain_text, safe_url, severity, to_utc

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PAGE = 2000
METRICS = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30")


def score_of(metrics):
    """(score, severity, version) from NVD's own rating if there is one; Nones when not rated yet."""
    for key in METRICS:
        rated = metrics.get(key) or []
        rated = sorted(rated, key=lambda m: m.get("type") != "Primary")
        for metric in rated:
            data = metric.get("cvssData") or {}
            score = data.get("baseScore")
            level = severity(data.get("baseSeverity"))
            if isinstance(score, (int, float)) and 0 <= score <= 10 and level:
                return float(score), level, str(data.get("version", ""))[:4]
    return None, None, None


def products_of(cve):
    """'Vendor product' names stated by the CVE record or NVD."""
    names = []
    for block in cve.get("affected") or []:
        for data in block.get("affectedData") or []:
            vendor, product = plain_text(data.get("vendor")), plain_text(data.get("product"))
            if product and product.lower() not in ("n/a", "unknown"):
                names.append(product if not vendor or vendor.lower() in ("n/a", "unknown") or product.lower().startswith(vendor.lower()) else f"{vendor} {product}")
    if not names:
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    cpe = re.split(r"(?<!\\):", match.get("criteria", ""))
                    if match.get("vulnerable") and len(cpe) > 5:
                        names.append(f"{cpe[3]} {cpe[4]}".replace("_", " ").replace("\\", ""))
    return list(dict.fromkeys(excerpt(n, 80) for n in names))[:8]


def title_of(description, kev):
    """CISA's name of the vulnerability, else the first sentence of the description.
    NVD has no titles, and none is invented here."""
    if kev:
        return excerpt(kev.get("vulnerabilityName"), 140)
    return excerpt(re.split(r"(?<=[a-z0-9)])\.\s", description, maxsplit=1)[0], 140)


def parse_cve(cve, kev=None, now=None):
    if cve.get("vulnStatus") == "Rejected" or not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve.get("id", "")):
        return None
    description = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
    published = to_utc(cve.get("published"), now)
    description = plain_text(description)
    if not (description and published):
        return None
    score, level, version = score_of(cve.get("metrics") or {})
    links = [safe_url(r.get("url")) for r in cve.get("references") or []]
    return {
        "id": cve["id"],
        "title": title_of(description, kev),
        "description": excerpt(description, 900),
        "score": score,
        "severity": level,
        "cvss": version,
        "published": published,
        "modified": to_utc(cve.get("lastModified"), now) or published,
        "products": products_of(cve),
        "exploited": bool(kev),
        "action": excerpt(kev.get("requiredAction"), 300) if kev else None,
        "references": list(dict.fromkeys(u for u in links if u))[:5],
        "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
    }


def parse_kev(body):
    data = json.loads(body)
    return {v["cveID"]: v for v in data["vulnerabilities"] if isinstance(v, dict) and v.get("cveID")}


def fetch_kev(get=fetch):
    try:
        return parse_kev(get(KEV))
    except (ValueError, KeyError, TypeError) as e:
        raise FetchError("KEV list not readable") from e


def fetch_cves(kev, days=4, get=fetch, sleep=time.sleep, now=None):
    """CVEs changed in the last [days]; a rating often comes days after publication."""
    now = now or datetime.now(timezone.utc)
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    stamp = "%Y-%m-%dT%H:%M:%S.000Z"
    found, start = [], 0
    while True:
        query = urlencode({
            "lastModStartDate": (now - timedelta(days=days)).strftime(stamp),
            "lastModEndDate": now.strftime(stamp),
            "resultsPerPage": PAGE,
            "startIndex": start,
        })
        try:
            data = json.loads(get(f"{NVD}?{query}", headers=headers))
            rows, total = data["vulnerabilities"], int(data["totalResults"])
        except (ValueError, KeyError, TypeError) as e:
            raise FetchError("NVD answer not readable") from e
        found += [c for c in (parse_cve(r.get("cve") or {}, kev.get((r.get("cve") or {}).get("id")), now) for r in rows) if c]
        start += PAGE
        if start >= total or not rows:
            return found
        sleep(6)  # NVD asks for six seconds between requests


def select(new, old, kev, now=None, keep_days=45, exploited=80, severe=160, latest=80):
    """The CVEs worth showing, newest first."""
    now = now or datetime.now(timezone.utc)
    oldest = (now - timedelta(days=keep_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by_id = {c["id"]: c for c in old}
    by_id.update({c["id"]: c for c in new})
    ordered = sorted((c for c in by_id.values() if c["published"] >= oldest), key=lambda c: (c["published"], c["id"]), reverse=True)
    keep = {c["id"] for c in ordered[:latest]}
    keep |= {c["id"] for c in [c for c in ordered if c["severity"] in ("CRITICAL", "HIGH")][:severe]}
    keep |= {c["id"] for c in [c for c in ordered if c["exploited"]][:exploited]}
    return [c for c in ordered if c["id"] in keep]
