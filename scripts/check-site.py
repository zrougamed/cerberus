#!/usr/bin/env python3
"""Check the built site: every internal link, asset and #fragment must exist."""
import pathlib
import sys
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent / "public"
BASE = "https://zrougamed.github.io/cerberus/"


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.refs: list[str] = []
        self.h1 = 0
        self.inline: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.append(a["id"])
        if tag == "h1":
            self.h1 += 1
        if "style" in a or tag == "style" or (tag == "script" and "src" not in a):
            self.inline.append(tag)
        for key in ("href", "src"):
            if a.get(key):
                self.refs.append(a[key])


def main() -> int:
    pages: dict[pathlib.Path, Page] = {}
    for f in ROOT.rglob("*.html"):
        p = Page()
        p.feed(f.read_text())
        pages[f] = p
    if not pages:
        print("public/ is empty; run hugo first", file=sys.stderr)
        return 1
    errors, links = [], 0
    for f, p in pages.items():
        rel = f.relative_to(ROOT).as_posix()
        url = BASE + rel.removesuffix("index.html")
        if p.h1 != 1:
            errors.append(f"{rel}: {p.h1} h1 elements")
        for i in sorted({i for i in p.ids if p.ids.count(i) > 1}):
            errors.append(f"{rel}: duplicate id {i}")
        for tag in p.inline:
            errors.append(f"{rel}: inline style or script on <{tag}>, blocked by the CSP")
        for ref in p.refs:
            u = urlsplit(urljoin(url, ref))
            if u.scheme not in ("http", "https") or u.netloc != urlsplit(BASE).netloc:
                continue
            links += 1
            path = unquote(u.path)
            if not path.startswith("/cerberus/"):
                errors.append(f"{rel}: {ref} points outside the site")
                continue
            target = ROOT / path.removeprefix("/cerberus/")
            if target.is_dir():
                target /= "index.html"
            if not target.is_file():
                errors.append(f"{rel}: broken link {ref}")
            elif u.fragment and target in pages and unquote(u.fragment) not in pages[target].ids:
                errors.append(f"{rel}: no such section {ref}")
    print("\n".join(errors) or f"{len(pages)} pages, {links} internal links, no problems")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
