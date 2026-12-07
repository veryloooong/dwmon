"""Discover public Secretline files using the Scripted collector JSON protocol."""

import json
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

BASE = "https://secretline.top"
FILE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


class Index(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.items = []
        self.depth = 0
        self.current = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag != "div":
            return
        self.depth += 1
        fields = dict(attrs)
        classes = set((fields.get("class") or "").split())
        key = fields.get("data-file-id") or ""
        if self.current is None and "file-item" in classes and FILE_ID.fullmatch(key):
            self.current = (key, self.depth, "file-item--vip" in classes, [])

    def handle_data(self, data):
        if self.current:
            self.current[3].append(data)

    def handle_endtag(self, tag):
        if tag != "div":
            return
        if self.current and self.current[1] == self.depth:
            key, _, vip, title = self.current
            self.items.append((key, vip or "[vip]" in "".join(title).lower()))
            self.current = None
        self.depth -= 1


class Mirrors(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.download = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag != "a" or self.download:
            return
        parsed = urlsplit(dict(attrs).get("href") or "")
        key = parsed.path.removeprefix("/u/").rstrip("/")
        if parsed.scheme == "https" and parsed.netloc == "pixeldrain.com" and parsed.path.startswith("/u/"):
            if FILE_ID.fullmatch(key):
                self.download = f"https://pixeldrain.com/api/file/{key}"


def request(**payload):
    print(json.dumps(payload), flush=True)
    return json.loads(input())


def main():
    seen = set(json.loads(input())["seen_ids"])
    skipped = 0
    total = 0
    page = 1
    pages = 1
    while page <= min(pages, 5) and total < 15:
        html = request(op="page", url=f"{BASE}/?page={page}")["html"]
        pages = max((int(match) for match in re.findall(r"[?&]page=(\d{1,5})", html)), default=page)
        for file_id, vip in Index(html).items:
            if file_id in seen:
                continue
            seen.add(file_id)
            if vip:
                skipped += 1
                continue
            details = request(op="page", url=f"{BASE}/file/{file_id}").get("html")
            download = Mirrors(details).download if details else None
            if download:
                request(op="item", id=file_id, url=download)
            else:
                request(op="skip", id=file_id)
                skipped += 1
            total += 1
            if total == 15:
                break
        page += 1
    print(json.dumps({"op": "done", "skipped": skipped}), flush=True)


if __name__ == "__main__":
    main()
