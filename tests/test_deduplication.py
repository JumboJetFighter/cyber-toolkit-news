import unittest

from aggregator.categorize import categorize
from aggregator.deduplicate import merge


def a(n, title=None, url=None, source="S", published="2026-12-30T10:00:00Z", **more):
    return {"id": str(n), "title": title or f"Title {n}", "url": url or f"https://e.com/{n}", "source": source, "published": published, **more}


class DeduplicationTest(unittest.TestCase):
    def test_doubles(self):
        got = merge([a(1, summary="new"), a(2, url="https://www.e.com/3/"), a(4, title="TITLE - 5")],
                    [a(1, summary="old"), a(3), a(5, title="Title 5"), a(6)], 10)
        self.assertEqual(sorted(i["id"] for i in got), ["1", "2", "4", "6"])
        self.assertEqual(next(i for i in got if i["id"] == "1")["summary"], "new")

    def test_same_headline_elsewhere_or_later_is_kept(self):
        got = merge([a(1, title="Patch Tuesday"), a(2, title="Patch Tuesday", source="T"), a(3, title="Patch Tuesday", published="2026-11-10T00:00:00Z")], [], 10)
        self.assertEqual(len(got), 3)

    def test_order_and_limit(self):
        got = merge([a(1, published="2026-12-01T00:00:00Z")], [a(2, published="2026-12-31T00:00:00Z"), a(3, published="2026-12-15T00:00:00Z")], 2)
        self.assertEqual([i["id"] for i in got], ["2", "3"])

    def test_categories(self):
        for title, first in {"Acme hit by ransomware": "ransomware", "Zoho Confirms Hackers Stole Customer Data": "breaches", "New Android trojan found": "malware",
                             "Bug bounty program opens": "vulnerabilities", "ChatGPT adds a feature": "ai", "Cisco announces routers": "network", "Happy birthday": "general"}.items():
            self.assertEqual(categorize(title)[0], first, title)
        self.assertIn("bugbounty", categorize("Bug bounty program opens"))
        self.assertEqual(categorize("Rates rise again", "Rather accurate"), ["general"])


if __name__ == "__main__":
    unittest.main()
