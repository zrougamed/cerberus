#!/usr/bin/env python3
"""Copy docs/*.md from the release named in SOURCE_REF into generated/docs.

Titles, order and descriptions come from data/nav.toml. The build stops when a
page in the release is missing from the navigation, or the other way round.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "generated" / "docs"


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True
    ).stdout


def main() -> int:
    ref = (ROOT / "SOURCE_REF").read_text().strip()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", ref):
        print(f"SOURCE_REF must be a release tag like v1.2.3, got {ref!r}", file=sys.stderr)
        return 1
    tag = f"refs/tags/{ref}"
    nav = tomllib.loads((ROOT / "data" / "nav.toml").read_text())
    pages = [p for g in nav["groups"] for p in g["pages"]]
    wanted = {p["slug"]: p for p in pages if not p.get("local")}
    names = git("ls-tree", "--name-only", tag, "docs/").splitlines()
    found = {pathlib.PurePath(n).stem for n in names if n.endswith(".md")} - {"README"}
    problems = [f"docs/{s}.md is not listed in data/nav.toml" for s in sorted(found - set(wanted))]
    problems += [f"docs/{s}.md does not exist in {ref}" for s in sorted(set(wanted) - found)]
    problems += [
        f"content/docs/{p['slug']}.md does not exist"
        for p in pages
        if p.get("local") and not (ROOT / "content" / "docs" / f"{p['slug']}.md").is_file()
    ]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1

    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    for slug, page in wanted.items():
        body = git("show", f"{tag}:docs/{slug}.md")
        body, n = re.subn(r"\A\s*# [^\n]*\n", "", body)
        if n != 1:
            print(f"docs/{slug}.md does not start with a level-1 heading", file=sys.stderr)
            return 1
        front = {
            "title": page["title"],
            "description": page["description"],
            "params": {"source": f"docs/{slug}.md"},
        }
        # JSON front matter: no quoting rules to get wrong.
        (OUT / f"{slug}.md").write_text(json.dumps(front, indent=2) + "\n" + body)
    print(f"{len(wanted)} pages from {ref}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
