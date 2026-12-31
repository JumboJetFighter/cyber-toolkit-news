import unittest
from datetime import datetime, timezone

from aggregator.fetch_advisories import fetch_certin, parse_certin_list, parse_cisa
from aggregator.fetch_rss import FeedError, fetch_source, parse_feed
from aggregator.normalize import excerpt, plain_text, safe_url, to_utc

NOW = datetime(2026, 12, 31, 12, tzinfo=timezone.utc)
SOURCE = {"id": "ex", "name": "Example", "url": "https://example.com/feed", "hosts": ["example.com"]}


def feed(*items):
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>{''.join(items)}</channel></rss>".encode()


def item(title="Router flaw CVE-2026-12345 exploited", link="https://example.com/a?utm_source=rss", date="Thu, 31 Dec 2026 08:00:00 +0530", text="Short <b>text</b>"):
    return f"<item><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate><description><![CDATA[{text}]]></description></item>"


class RssTest(unittest.TestCase):
    def test_good_item(self):
        [a] = parse_feed(feed(item()), SOURCE, NOW)
        self.assertEqual(a["published"], "2026-12-31T02:30:00Z")
        self.assertEqual(a["url"], "https://example.com/a")
        self.assertEqual(a["summary"], "Short text")
        self.assertEqual(a["cves"], ["CVE-2026-12345"])
        self.assertEqual(a["source"], "Example")
        self.assertIn("vulnerabilities", a["categories"])
        self.assertIn("network", a["categories"])
        self.assertNotIn("image", a)

    def test_bad_items_are_skipped(self):
        bad = [item(title=""), item(link="http://example.com/a"), item(link="https://evil.test/a"), item(link="javascript:alert(1)"),
               item(date="soon"), item(date="Thu, 31 Dec 2099 08:00:00 GMT"), "<item/>"]
        self.assertEqual(parse_feed(feed(*bad), SOURCE, NOW), [])
        self.assertEqual(len(parse_feed(feed(*bad, item()), SOURCE, NOW)), 1)

    def test_invalid_feeds(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss><channel><item><title>&b;</title></item></channel></rss>'
        for body in (b"", b"<html><body>Blocked</body></html>", b"<rss><channel><item>", b"not xml", bomb):
            with self.assertRaises(FeedError):
                parse_feed(body, SOURCE, NOW)
        with self.assertRaises(FeedError):  # valid but empty
            fetch_source(SOURCE, get=lambda url: feed())

    def test_never_the_whole_article(self):
        [a] = parse_feed(feed(item(text="word " * 2000)), SOURCE, NOW)
        self.assertLessEqual(len(a["summary"]), 220)
        self.assertTrue(a["summary"].endswith("…"))

    def test_text(self):
        self.assertEqual(plain_text("<p>a&amp;b</p><script>x()</script> \u202e\x00c"), "a&b c")
        self.assertEqual(plain_text(None), "")
        self.assertEqual(excerpt("Hello there [...]", 50), "Hello there…")

    def test_urls(self):
        for bad in ("http://a.com", "https://user@a.com/", "https://a.com:8443/", "ftp://a.com", "https://localhost/", "https://a.com/<x>", "", None, "https://notexample.com"):
            self.assertIsNone(safe_url(bad, ["example.com"] if bad == "https://notexample.com" else None), bad)
        self.assertEqual(safe_url("https://www.example.com/x?a=1&utm_medium=rss#top", ["example.com"]), "https://www.example.com/x?a=1")

    def test_dates(self):
        self.assertEqual(to_utc("Wed, 30 Dec 26 12:00:00 +0000", NOW), "2026-12-30T12:00:00Z")
        self.assertEqual(to_utc("2026-12-31T18:08:49.704", datetime(2026, 12, 31, 20, tzinfo=timezone.utc)), "2026-12-31T18:08:49Z")
        self.assertIsNone(to_utc("", NOW))


CERTIN_HOME = """<a href='s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0637'>CERT-In Vulnerability Note CIVN-2026-0637</a><br>
<span>(December  30, 2026)</span><script>document.write(convertHTMLtoText('BOLA Vulnerability in KFinKart '));</script>
<a href='s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0067'>CERT-In Advisory</a>
<span>(Someday)</span><script>document.write(convertHTMLtoText('No date'));</script>"""
CERTIN_PAGE = """<b>CIVN-2026-0637</b> Original Issue Date:December 30, 2026 <br>Severity Rating: HIGH <br>Systems Affected
<ul><li>KFinKart 4.5.174</ul> Overview <p>A vulnerability has been reported.</p> Target Audience: all. CVE Name CVE-2026-156523"""


class AdvisoryTest(unittest.TestCase):
    def test_cisa(self):
        [a] = parse_cisa(feed(item("Adds two", "https://www.cisa.gov/news-events/alerts/2026/12/30/adds-two", text="<a>CVE-2026-1111</a>")), NOW)
        self.assertEqual((a["id"], a["cves"], a["severity"]), ("cisa-adds-two", ["CVE-2026-1111"], None))

    def test_certin(self):
        self.assertEqual(parse_certin_list(CERTIN_HOME), [("CIVN-2026-0637", "BOLA Vulnerability in KFinKart", "2026-12-30T00:00:00Z")])
        get = lambda url: (CERTIN_HOME if url.endswith("PUBWEL01") else CERTIN_PAGE).encode()
        [a] = fetch_certin(set(), get=get, sleep=lambda s: None, now=NOW)
        self.assertEqual((a["severity"], a["cves"]), ("HIGH", ["CVE-2026-156523"]))
        self.assertNotIn("has been reported", str(a))  # no text without permission
        self.assertEqual(fetch_certin({"CIVN-2026-0637"}, get=get, sleep=lambda s: None, now=NOW), [])

    def test_certin_changed_its_pages(self):
        with self.assertRaises(FeedError):
            fetch_certin(set(), get=lambda url: b"<html>New site</html>", sleep=lambda s: None, now=NOW)


if __name__ == "__main__":
    unittest.main()
