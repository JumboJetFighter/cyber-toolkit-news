"""News headlines from the publishers' own RSS feeds.

Only the headline, a short excerpt of the feed's own description, the date and
the link are kept. Never the article text (content:encoded is not read) and no
pictures: none of the feeds gives permission to reuse them.
"""
import hashlib

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from .categorize import categorize
from .net import fetch
from .normalize import excerpt, find_cves, plain_text, safe_url, to_utc

EXCERPT = 220
SOURCES = [
    {"id": "thn", "name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "hosts": ["thehackernews.com"]},
    {"id": "krebs", "name": "KrebsOnSecurity", "url": "https://krebsonsecurity.com/feed/", "hosts": ["krebsonsecurity.com"]},
    # BleepingComputer is left out on purpose: see "Sources that are not used" in README.md.
]


class FeedError(Exception):
    pass


def feed_items(body):
    """The <item> elements of an RSS document; FeedError if it is not one."""
    try:
        root = ElementTree.fromstring(body)
    except (ElementTree.ParseError, DefusedXmlException, ValueError, LookupError) as e:
        raise FeedError(f"not valid RSS: {type(e).__name__}") from e
    if root.tag != "rss":
        raise FeedError("not an RSS document")
    return root.findall("./channel/item")


def parse_feed(body, source, now=None):
    result = []
    for item in feed_items(body):
        title = excerpt(item.findtext("title"), 200)
        url = safe_url(item.findtext("link"), source["hosts"])
        published = to_utc(item.findtext("pubDate"), now)
        if not (title and url and published):
            continue
        text = plain_text(item.findtext("description"))
        result.append({
            "id": source["id"] + "-" + hashlib.sha256(url.encode()).hexdigest()[:16],
            "title": title,
            "summary": excerpt(item.findtext("description"), EXCERPT),
            "url": url,
            "source": source["name"],
            "published": published,
            "categories": categorize(title, text),
            "cves": find_cves(title, text),
        })
    return result


def fetch_source(source, get=fetch):
    items = parse_feed(get(source["url"]), source)
    if not items:
        raise FeedError("the feed has no usable items")
    return items
