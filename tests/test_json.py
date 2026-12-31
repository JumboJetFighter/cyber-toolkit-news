import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aggregator import generate_json as g
from aggregator.net import FetchError, fetch


def article(n, source="KrebsOnSecurity"):
    return {"id": str(n), "title": f"T{n}", "summary": "", "url": f"https://e.com/{n}", "source": source, "published": f"2026-12-{n:02d}T00:00:00Z", "categories": ["general"], "cves": []}


class JsonTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name)

    def read(self, name):
        return json.loads((self.data / f"{name}.json").read_text("utf-8"))

    def run_news(self, fetch_source):
        with mock.patch.object(g, "fetch_source", fetch_source):
            return g.main(["news", "--data", str(self.data)])

    def test_failed_source_keeps_the_saved_news(self):
        self.assertEqual(self.run_news(lambda s: [article(1 if s["id"] == "krebs" else 2, s["name"])]), 0)

        def one_fails(source):
            if source["id"] == "krebs":
                raise FetchError("HTTP 503")
            return [article(3, source["name"])]

        self.assertEqual(self.run_news(one_fails), 0)
        self.assertEqual([i["id"] for i in self.read("news")["items"]], ["3", "2", "1"])
        status = self.read("status")["sources"]["KrebsOnSecurity"]
        self.assertFalse(status["ok"])
        self.assertIsNotNone(status["last_success"])

    def test_all_failed(self):
        self.run_news(lambda s: [article(1)])
        before = self.read("news")

        def fails(source):
            raise RuntimeError("anything")

        self.assertEqual(self.run_news(fails), 1)
        self.assertEqual(self.read("news"), before)  # same items, same updated_at

    def test_damaged_file(self):
        (self.data / "news.json").write_text("{ broken")
        self.assertEqual(self.run_news(lambda s: [article(1)]), 0)
        self.assertEqual(len(self.read("news")["items"]), 1)
        self.assertFalse(list(self.data.glob("*.part")))

    def test_exploited_mark_survives_without_cisa(self):
        cve = {"id": "CVE-2026-10001", "title": "Name", "description": "D", "url": "https://e.com", "published": "2999-01-01T00:00:00Z", "severity": None, "exploited": True, "action": "Update"}
        with mock.patch.object(g, "fetch_kev", lambda: {}), mock.patch.object(g, "fetch_cves", lambda kev, days: [cve]):
            g.main(["cves", "--data", str(self.data)])

        def fails():
            raise FetchError("HTTP 403")

        with mock.patch.object(g, "fetch_kev", fails), mock.patch.object(g, "fetch_cves", lambda kev, days: [{**cve, "title": "D", "exploited": False, "action": None}]):
            g.main(["cves", "--data", str(self.data)])
        self.assertEqual(self.read("cves")["items"], [cve])

    def test_advisories_keep_both_sources(self):
        cisa = [{**article(n, "CISA"), "severity": None} for n in range(1, 29)]
        certin = [{**article(1, "CERT-In"), "id": "CIVN-2026-0001", "url": "https://e.com/c", "severity": "HIGH"}]
        with mock.patch.object(g, "fetch_cisa", lambda: cisa), mock.patch.object(g, "fetch_certin", lambda known: certin):
            g.main(["advisories", "--data", str(self.data)])
        self.assertEqual({i["source"] for i in self.read("advisories")["items"]}, {"CISA", "CERT-In"})

    def test_only_https(self):
        with self.assertRaises(FetchError):
            fetch("http://example.com")

    def test_error_text_has_no_address_or_key(self):
        import urllib.error
        import urllib.request
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError("https://x.y/?k=secret", 404, "secret", {}, None)
        with mock.patch.object(urllib.request, "build_opener", return_value=opener), self.assertRaises(FetchError) as e:
            fetch("https://x.y/?k=secret", headers={"apiKey": "secret"})
        self.assertEqual(str(e.exception), "HTTP 404")


if __name__ == "__main__":
    unittest.main()
