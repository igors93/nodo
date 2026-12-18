#!/usr/bin/env python3
"""Check local Markdown links without relying on a network service."""

from bisect import bisect_right
from functools import lru_cache
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?\[[^\]]*\]\((?:<([^>]+)>|([^\s)]+))(?:\s+[^)]*)?\)")
INLINE_CODE = re.compile(r"`[^`]*`")
HTML_LINK = re.compile(r'<(?:a|img)\s+[^>]*?\b(?:href|src)=["\']([^"\']+)["\']', re.I)
DEFINITION = re.compile(r'^ {0,3}\[[^\]\n]+\]:\s*(?:<([^>]+)>|(\S+))', re.M)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*$")


def markdown_files():
    yield from ROOT.glob("*.md")
    yield from (ROOT / "docs").rglob("*.md")
    # Reports and local package caches are generated output.
    yield from (ROOT / "diagnostics/python").rglob("*.md")


def prose(source):
    fence = None
    for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        if fence:
            if line.strip().startswith(fence) and not line.strip().strip(fence[0]):
                fence = None
            continue
        match = FENCE.match(line)
        if match:
            fence = match[1]
        else:
            yield number, line


@lru_cache(maxsize=None)
def anchors(source):
    # GitHub-style slugs for the ATX headings used in this repository.
    found = set()
    for _, line in prose(source):
        heading = HEADING.match(line)
        if heading:
            title = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading[1])
            slug = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
            unique = slug
            suffix = 0
            while unique in found:
                suffix += 1
                unique = f"{slug}-{suffix}"
            found.add(unique)
    return found


def links(source):
    # A link's label can wrap across multiple lines. Keep source locations
    # even when fenced examples intervene between paragraphs.
    lines = dict(prose(source))
    body = "\n".join(INLINE_CODE.sub("", lines.get(n, "")) for n in range(1, max(lines, default=0) + 1))
    starts = [0] + [i + 1 for i, char in enumerate(body) if char == "\n"]
    for pattern in (LINK, HTML_LINK, DEFINITION):
        for match in pattern.finditer(body):
            yield bisect_right(starts, match.start()), match[1] or match[2]


def check(source):
    for line_no, target in links(source):
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or target.startswith("//"):
            continue
        location = f"{source.relative_to(ROOT)}:{line_no}"
        path = Path(unquote(parsed.path))
        if path.anchor:
            yield f"{location}: absolute local link: {target}"
            continue
        resolved = (source.parent / path).resolve() if parsed.path else source
        if not resolved.is_relative_to(ROOT) or not resolved.exists():
            yield f"{location}: missing: {target}"
        elif parsed.fragment and resolved.suffix == ".md" and unquote(parsed.fragment) not in anchors(resolved):
            yield f"{location}: missing anchor: {target}"


def main():
    errors = [error for source in markdown_files() for error in check(source)]

    for error in errors:
        print(error, file=sys.stderr)
    print(f"Checked local Markdown links: {len(errors)} error(s)")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
