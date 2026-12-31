"""Cleaning and checking of everything that comes from outside."""
import html
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
_CONTROL = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b\u2028-\u202e\u2066-\u2069\ufeff]")


class _Text(HTMLParser):
    SKIP = {"script", "style", "iframe", "object"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        self.skip += tag in self.SKIP
        self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        self.parts.append(" ")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def plain_text(value):
    """HTML to one line of plain text. Safe for None and broken markup."""
    if not value:
        return ""
    parser = _Text()
    parser.feed(str(value))
    parser.close()
    text = _CONTROL.sub(" ", html.unescape("".join(parser.parts)))
    text = re.sub(r"\s+", " ", text)
    return re.sub(r"\s+([,.;:!?)])", r"\1", text).strip()


def excerpt(value, limit):
    """At most [limit] characters, cut between words."""
    text = re.sub(r"\s*\[(\.\.\.|…)\]$", "…", plain_text(value))
    if len(text) <= limit:
        return text
    return text[: limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:.-") + "…"


def to_utc(value, now=None):
    """RSS or ISO date to 'YYYY-MM-DDTHH:MM:SSZ'. None if unusable or in the future."""
    if not value:
        return None
    value = str(value).strip()
    try:
        date = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    try:
        date = date.astimezone(timezone.utc)
    except OverflowError:
        return None
    if date > now + timedelta(days=1) or date.year < 1999:
        return None
    return date.strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_url(value, hosts=None):
    """The https URL without tracking and fragment, or None. [hosts] limits the site."""
    if not value:
        return None
    try:
        parts = urlsplit(str(value).strip())
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username or parts.password or port not in (None, 443):
        return None
    if "." not in host or not re.fullmatch(r"[a-z0-9.-]+", host) or re.search(r"[\s<>\"'\\]", str(value).strip()):
        return None
    if hosts and not any(host == h or host.endswith("." + h) for h in hosts):
        return None
    query = "&".join(p for p in parts.query.split("&") if p and not p.lower().startswith(("utm_", "fbclid", "gclid")))
    return urlunsplit(("https", host, parts.path or "/", query, ""))


def find_cves(*texts):
    found = []
    for text in texts:
        for cve in CVE_RE.findall(text or ""):
            if cve.upper() not in found:
                found.append(cve.upper())
    return found[:30]


def severity(value):
    value = str(value or "").strip().upper()
    return value if value in SEVERITIES else None
