"""Collects everything and writes the JSON files that the app reads.

    python -m aggregator.generate_json news              # headlines
    python -m aggregator.generate_json cves advisories   # NVD, CISA, CERT-In

A source that fails never removes what was collected before. The exit code is 1
only when every source of the run failed.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .deduplicate import merge
from .fetch_advisories import fetch_certin, fetch_cisa
from .fetch_nvd import fetch_cves, fetch_kev, select
from .fetch_rss import SOURCES, fetch_source

SCHEMA = 1
DATA = Path(__file__).resolve().parent.parent / "data"
NEWS_LIMIT, ADVISORY_LIMIT = 200, 80
REQUIRED = {
    "news": ("id", "title", "url", "source", "published", "categories"),
    "cves": ("id", "title", "description", "url", "published"),
    "advisories": ("id", "title", "url", "source", "published"),
}


def load(folder, name):
    """Saved items, or [] when the file is missing. Damaged entries are dropped."""
    try:
        data = json.loads((folder / f"{name}.json").read_text("utf-8"))
        return [i for i in data["items"] if valid(name, i)], data.get("updated_at")
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        return [], None


def valid(name, item):
    return isinstance(item, dict) and all(item.get(k) for k in REQUIRED[name]) and str(item["url"]).startswith("https://")


def save(folder, name, content):
    """Written to a second file first, so a crash never leaves half a file."""
    folder.mkdir(parents=True, exist_ok=True)
    text = json.dumps(content, ensure_ascii=False, indent=1, allow_nan=False) + "\n"
    json.loads(text)
    part = folder / f"{name}.json.part"
    part.write_text(text, "utf-8")
    os.replace(part, folder / f"{name}.json")


class Run:
    def __init__(self, folder, now=None):
        self.folder = folder
        self.now = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            self.status = json.loads((folder / "status.json").read_text("utf-8"))["sources"]
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            self.status = {}
        self.good = 0

    def source(self, name, action):
        """The result of [action], or None when it failed for any reason."""
        entry = self.status.setdefault(name, {"last_success": None})
        try:
            result = action()
        except Exception as e:  # one broken source must not stop the others
            entry.update(ok=False, error=f"{type(e).__name__}: {e}"[:200])
            print(f"FAILED {name}: {entry['error']}", file=sys.stderr)
            return None
        entry.update(ok=True, error=None, last_success=self.now)
        self.good += 1
        print(f"ok     {name}: {len(result)}")
        return result

    def write(self, name, items, updated):
        old = load(self.folder, name)[1]
        items = [i for i in items if valid(name, i)]
        save(self.folder, name, {"schema": SCHEMA, "updated_at": self.now if updated else old, "items": items})

    def news(self):
        old, _ = load(self.folder, "news")
        new, any_ok = [], False
        for source in SOURCES:
            items = self.source(source["name"], lambda: fetch_source(source))
            any_ok |= items is not None
            new += items or []
        self.write("news", merge(new, old, NEWS_LIMIT), any_ok)

    def cves(self):
        old, _ = load(self.folder, "cves")
        kev = self.source("CISA KEV", fetch_kev)
        known = kev or {}
        # Four days on the first run and after a long failure, else one: runs overlap on purpose.
        last = self.status.get("NVD", {}).get("last_success") or ""
        yesterday = (datetime.now(timezone.utc) - timedelta(hours=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        new = self.source("NVD", lambda: fetch_cves(known, days=1 if old and last > yesterday else 4))
        if kev is None and new:  # do not lose the "exploited" mark while CISA is away
            marked = {c["id"]: c for c in old if c.get("exploited")}
            new = [{**c, **{k: marked[c["id"]][k] for k in ("title", "exploited", "action")}} if c["id"] in marked else c for c in new]
        self.write("cves", select(new or [], old, known) if new is not None else old, new is not None)

    def advisories(self):
        old, _ = load(self.folder, "advisories")
        cisa = self.source("CISA", fetch_cisa)
        certin = self.source("CERT-In", lambda: fetch_certin({i["id"] for i in old}))
        # Each source has its own limit, so that a busy one cannot push out the other.
        items = []
        for name, new in (("CISA", cisa), ("CERT-In", certin)):
            items += merge(new or [], [i for i in old if i["source"] == name], ADVISORY_LIMIT // 2)
        items.sort(key=lambda i: (i["published"], i["source"]), reverse=True)
        self.write("advisories", items, cisa is not None or certin is not None)

    def finish(self):
        save(self.folder, "status", {"schema": SCHEMA, "checked_at": self.now, "sources": self.status})
        return 0 if self.good else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", nargs="+", choices=["news", "cves", "advisories"])
    parser.add_argument("--data", type=Path, default=DATA)
    args = parser.parse_args(argv)
    run = Run(args.data)
    for name in args.what:
        getattr(run, name)()
    return run.finish()


if __name__ == "__main__":
    sys.exit(main())
