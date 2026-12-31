"""Official advisories: CISA (RSS) and CERT-In (public web pages).

CERT-In has no RSS feed or API. Its public home page lists the newest notes and
advisories; that list is read, and each new entry's page once, for the rating
and the CVE ids. CERT-In allows its texts to be reproduced only after permission
by e-mail, so no text of the page is kept: the app shows the title and the link.
If CERT-In changes its pages, the entry is skipped and the saved ones stay.
"""
import re
import time

from .fetch_rss import FeedError, feed_items
from .net import FetchError, fetch
from .normalize import excerpt, find_cves, plain_text, safe_url, severity, to_utc

CISA = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
CERTIN = "https://www.cert-in.org.in/s2cMainServlet?pageid="
_CODE = re.compile(r"VLCODE=(CI(?:AD|VN)-\d{4}-\d{4})")
_DATE = re.compile(r"\(\s*([A-Z][a-z]+)\s+(\d{1,2}),\s+(\d{4})\s*\)")
_TITLE = re.compile(r"convertHTMLtoText\('(.*?)'\)\s*\)", re.S)
_MONTHS = "January February March April May June July August September October November December".split()


def parse_cisa(body, now=None):
    result = []
    for item in feed_items(body):
        title = excerpt(item.findtext("title"), 200)
        url = safe_url(item.findtext("link"), ["cisa.gov"])
        published = to_utc(item.findtext("pubDate"), now)
        if not (title and url and published):
            continue
        text = plain_text(item.findtext("description"))
        # ICS advisories start with this link line, which says nothing.
        summary = re.sub(r"^View CSAF\s*(Summary\s*)?", "", text)
        result.append({
            "id": "cisa-" + url.rsplit("/", 1)[-1][:100],
            "title": title,
            "summary": excerpt(summary, 400),
            "url": url,
            "source": "CISA",
            "published": published,
            "severity": None,  # CISA's feed has no rating of its own
            "cves": find_cves(text),
        })
    return result


def fetch_cisa(get=fetch):
    items = parse_cisa(get(CISA))
    if not items:
        raise FeedError("the feed has no usable items")
    return items


def parse_certin_list(page):
    """[(code, title, date)] from the home page."""
    found, places = [], list(_CODE.finditer(page))
    for i, place in enumerate(places):
        code = place.group(1)
        end = places[i + 1].start() if i + 1 < len(places) else place.end() + 2500
        part = page[place.end():end]
        date, title = _DATE.search(part), _TITLE.search(part)
        if not (date and title) or date.group(1) not in _MONTHS or code in [f[0] for f in found]:
            continue
        name = excerpt(title.group(1).replace("\\'", "'"), 200)
        if name:
            found.append((code, name, f"{date.group(3)}-{_MONTHS.index(date.group(1)) + 1:02d}-{int(date.group(2)):02d}T00:00:00Z"))
    return found


def parse_certin_page(page, code, title, published):
    text = plain_text(page)
    text = text[text.find(code):] if code in text else ""
    rating = re.search(r"Severity Rating\s*:\s*([A-Za-z]+)", text)
    if not rating:
        raise FeedError("page without a rating")

    kind = "02" if code.startswith("CIAD") else "01"
    return {
        "id": code,
        "title": title,
        "summary": "",
        "url": f"{CERTIN}PUBVLNOTES{kind}&VLCODE={code}",
        "source": "CERT-In",
        "published": published,
        "severity": severity(rating.group(1)),
        "cves": find_cves(text),
    }


def fetch_certin(known, get=fetch, sleep=time.sleep, now=None):
    """[known] ids are not read again. A page that fails is tried on the next run."""
    entries = parse_certin_list(get(CERTIN + "PUBWEL01").decode("iso-8859-1"))
    if not entries:
        raise FeedError("no entries found on the page")
    result, failed = [], 0
    for code, title, published in entries:
        if code in known or not to_utc(published, now):
            continue
        kind = "02" if code.startswith("CIAD") else "01"
        sleep(2)
        try:
            page = get(f"{CERTIN}PUBVLNOTES{kind}&VLCODE={code}").decode("iso-8859-1")
            result.append(parse_certin_page(page, code, title, published))
        except (FetchError, FeedError):
            failed += 1
    if failed and not result:
        raise FeedError("no advisory page could be read")
    return result
