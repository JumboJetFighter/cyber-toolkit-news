"""One careful way to download: https only, limited size, a few retries."""
import time
import urllib.error
import urllib.request

USER_AGENT = "CyberToolKitNews/1.0"
MAX_BYTES = 30 * 1024 * 1024


class FetchError(Exception):
    pass


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise FetchError("redirect away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, headers=None, timeout=40, tries=3, wait=6):
    if not url.startswith("https://"):
        raise FetchError("only https is allowed")
    opener = urllib.request.build_opener(_HttpsOnly)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    for attempt in range(tries):
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise FetchError("answer too large")
            return body
        except urllib.error.HTTPError as e:
            error = f"HTTP {e.code}"  # never the URL or headers: they may hold a key
            if e.code < 500 and e.code not in (403, 429):
                break
        except (OSError, urllib.error.URLError) as e:
            error = type(e).__name__
        if attempt + 1 < tries:
            time.sleep(wait * (attempt + 1))
    raise FetchError(error)
