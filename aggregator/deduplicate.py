"""Joins new and saved items without doubles."""
import re
from urllib.parse import urlsplit


def _title_key(item):
    return item["source"], re.sub(r"\W+", " ", item["title"].lower()).strip()


def _url_key(item):
    parts = urlsplit(item["url"])
    return parts.hostname.removeprefix("www."), parts.path.rstrip("/").lower(), parts.query


def merge(new, old, limit):
    """Newest first. A new item replaces the saved one with the same id, address or headline."""
    result, ids, urls, titles = [], set(), set(), set()
    for item in list(new) + list(old):
        url = _url_key(item)
        title = (*_title_key(item), item["published"][:10])
        if item["id"] in ids or url in urls or title in titles:
            continue
        ids.add(item["id"]), urls.add(url), titles.add(title)
        result.append(item)
    result.sort(key=lambda i: (i["published"], i["id"]), reverse=True)
    return result[:limit]
