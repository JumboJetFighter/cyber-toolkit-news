import json
import unittest
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from aggregator.fetch_nvd import fetch_cves, parse_cve, score_of, select
from aggregator.net import FetchError

NOW = datetime(2026, 12, 31, 12, tzinfo=timezone.utc)


def metric(score, level, kind="Primary", version="3.1"):
    return {"type": kind, "cvssData": {"baseScore": score, "baseSeverity": level, "version": version}}


def raw(n=1, **more):
    return {"id": f"CVE-2026-{10000 + n}", "vulnStatus": "Received", "published": "2026-12-30T10:00:00.000", "lastModified": "2026-12-31T10:00:00.000",
            "descriptions": [{"lang": "es", "value": "Hola"}, {"lang": "en", "value": "Acme 1.2 has a flaw. It is bad."}], "metrics": {}, **more}


class CveTest(unittest.TestCase):
    def test_full(self):
        c = parse_cve(raw(metrics={"cvssMetricV31": [metric(5.0, "MEDIUM", "Secondary"), metric(9.8, "CRITICAL")]},
                          affected=[{"affectedData": [{"vendor": "Acme", "product": "Router"}, {"vendor": "n/a", "product": "n/a"}]}],
                          references=[{"url": "https://acme.com/fix"}, {"url": "javascript:x"}]), now=NOW)
        self.assertEqual((c["score"], c["severity"], c["cvss"]), (9.8, "CRITICAL", "3.1"))
        self.assertEqual((c["title"], c["products"], c["references"]), ("Acme 1.2 has a flaw", ["Acme Router"], ["https://acme.com/fix"]))
        self.assertFalse(c["exploited"])

    def test_missing_score_stays_missing(self):
        for metrics in ({}, {"cvssMetricV31": []}, {"cvssMetricV31": [{}]}, {"cvssMetricV31": [metric(99, "HIGH")]}, {"cvssMetricV31": [metric(5, "SPICY")]}, {"ssvcV203": [{}]}):
            self.assertEqual(score_of(metrics), (None, None, None))
        self.assertIsNone(parse_cve(raw(), now=NOW)["severity"])

    def test_products_from_configurations(self):
        c = parse_cve(raw(configurations=[{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:big_co:app:1.0:*:*:*:*:*:*:*"}]}]}]), now=NOW)
        self.assertEqual(c["products"], ["big co app"])

    def test_unusable(self):
        self.assertIsNone(parse_cve(raw(vulnStatus="Rejected"), now=NOW))
        self.assertIsNone(parse_cve(raw(descriptions=[]), now=NOW))
        self.assertIsNone(parse_cve({}, now=NOW))

    def test_exploited(self):
        c = parse_cve(raw(), {"vulnerabilityName": "Acme Flaw", "requiredAction": "Update."}, NOW)
        self.assertEqual((c["title"], c["exploited"], c["action"]), ("Acme Flaw", True, "Update."))

    def test_pages_and_rate_limit(self):
        waits, starts = [], []

        def get(url, headers):
            start = int(parse_qs(urlsplit(url).query)["startIndex"][0])
            starts.append(start)
            return json.dumps({"totalResults": 2500, "vulnerabilities": [{"cve": raw(start)}]}).encode()

        self.assertEqual(len(fetch_cves({}, get=get, sleep=waits.append, now=NOW)), 2)
        self.assertEqual((starts, waits), ([0, 2000], [6]))
        with self.assertRaises(FetchError):
            fetch_cves({}, get=lambda url, headers: b"<html>", now=NOW)

    def test_select(self):
        def cve(n, level=None, exploited=False, day=30):
            return {"id": f"CVE-2026-{n}", "published": f"2026-12-{day:02d}T00:00:{n % 60:02d}Z", "severity": level, "exploited": exploited}
        old = [cve(1, "HIGH", day=20), cve(2, exploited=True, day=10), {**cve(3), "published": "2026-01-01T00:00:00Z"}, cve(4, day=5)]
        got = select([cve(n) for n in range(100, 105)] + [cve(1, "CRITICAL", day=20)], old, {}, NOW, latest=5)
        ids = [c["id"] for c in got]
        self.assertEqual(ids[-2:], ["CVE-2026-1", "CVE-2026-2"])
        self.assertEqual(len(ids), 7)
        self.assertEqual(got[-2]["severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()
