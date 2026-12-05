#!/usr/bin/env python3
"""Checks the handbook in docs/src against the repository it describes.

mdBook's link checker (mdbook-linkcheck2) covers links between book pages
but not their #anchors. This covers that, and what the checker cannot see
because the book links to repository files on GitHub instead of copying them:

1. Every link to https://github.com/dbrucknr/pathvector/{blob,tree}/main/<path>
   names a path that exists in this checkout, and an #anchor on a Markdown
   file names one of its headings (GitHub's heading slugs). An #anchor on a
   link between book pages names a heading of that page (mdBook's ids are
   formed the same way for the headings used here).
2. Every `just <recipe>` quoted in code names a recipe the Justfile defines.
3. Every single-line `run:` command in .github/workflows/ci.yml that invokes
   cargo appears verbatim in the book, so a change to CI's commands has to
   update the command reference too.
4. The pages scripts/gen-docs.py renders under docs/src/gen are present and
   complete: every page of the book, generated or written, is in SUMMARY.md;
   every crate's RFC.md has its page; the API reference has one row per `rpc`
   in proto/ and a heading per message and enum; the capacity page has one row
   per row of capacity.csv.
5. Every decimal figure the performance page states in its own text appears in
   the result files it summarises, so a figure cannot be typed in by hand.
6. Every {{#include}} names a file that exists and, for a named anchor, a
   file that holds that ANCHOR.
7. If the book has been built (docs/book/html), every relative link and asset
   in the HTML resolves to a file and every #fragment to an id in it.

Run scripts/gen-docs.py first, then this, from anywhere. Exits 1 on any
failure.
"""

import csv
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
BOOK = ROOT / "docs" / "src"
REPO_LINK = re.compile(
    r"https://github\.com/dbrucknr/pathvector/(?:blob|tree)/main/([^\s)#>\"']*)(?:#([^\s)>\"']*))?"
)
# A link between book pages: `](page.md)`, `](page.md#anchor)` or `](#anchor)`.
BOOK_LINK = re.compile(r"\]\((?![a-z]+:)([^)\s#]*\.md)?(?:#([^)\s]+))?\)")
FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`([^`]+)`")
JUST_USE = re.compile(r"(?:^|[\s(|;&])just ([a-z][a-z0-9_-]*)")
RECIPE = re.compile(r"^([A-Za-z_][\w-]*)\b[^:\n]*:(?!=)")
CI_CARGO_RUN = re.compile(r"^\s*(?:- )?run: (.*\bcargo .*)$")
GEN = BOOK / "gen"
INCLUDE = re.compile(r"\{\{#include ([^}\s]+)\}\}")
SUMMARY_LINK = re.compile(r"\]\(([^)\s]+\.md)\)")
PROTO_RPC = re.compile(r"^\s*rpc\s+(\w+)", re.M)
PROTO_TYPE = re.compile(r"^\s*(?:message|enum)\s+(\w+)", re.M)
DECIMAL = re.compile(r"(?<![\w.])\d+\.\d+(?![\w.])")
# The page whose own figures must come from the result files, and those files.
PERFORMANCE_PAGE = BOOK / "performance" / "index.md"
RESULT_SOURCES = ["pathvector-stress/results", "pathvector-loadtest/HEADTOHEAD.md"]


def slugify(heading: str) -> str:
    """GitHub's anchor for a Markdown heading's text."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(markdown: Path) -> set:
    seen = {}
    result = set()
    in_fence = False
    for line in markdown.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
        if not match:
            continue
        slug = slugify(match.group(2))
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        result.add(slug if count == 0 else f"{slug}-{count}")
    return result


def code_fragments(text: str):
    """Fenced code lines and inline code spans of a Markdown page."""
    in_fence = False
    for line in text.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            yield line
        else:
            yield from INLINE_CODE.findall(line)


def generated_checks(pages, included_in) -> list:
    if not GEN.is_dir():
        return [f"{GEN.relative_to(ROOT)} is missing: run scripts/gen-docs.py first"]
    errors = []

    summary = BOOK / "SUMMARY.md"
    listed = {
        (BOOK / link).resolve()
        for link in SUMMARY_LINK.findall(summary.read_text(encoding="utf-8"))
    }
    for page in pages:
        if page == summary or page.resolve() in included_in:
            continue
        if page.resolve() not in listed:
            errors.append(f"{page.relative_to(ROOT)} is not in SUMMARY.md")

    for rfc in sorted(ROOT.glob("*/RFC.md")):
        page = GEN / "rfc" / f"{rfc.parent.name}.md"
        if not page.exists():
            errors.append(f"{rfc.relative_to(ROOT)} has no rendered page {page.relative_to(ROOT)}")

    api = GEN / "api.md"
    api_text = api.read_text(encoding="utf-8") if api.exists() else ""
    services = api_text.split("## Services", 1)[-1].split("\n## ", 1)[0]
    methods = re.findall(r"^\| `(\w+)` \|", services, re.M)
    proto_text = "".join(
        p.read_text(encoding="utf-8") for p in sorted((ROOT / "proto").rglob("*.proto"))
    )
    rpcs = PROTO_RPC.findall(proto_text)
    if sorted(methods) != sorted(rpcs):
        errors.append(
            f"gen/api.md lists {len(methods)} methods, the proto defines {len(rpcs)} rpcs: "
            f"missing {sorted(set(rpcs) - set(methods))}, extra {sorted(set(methods) - set(rpcs))}"
        )
    # Nested types are headed with their qualified name, e.g. AsSegment.Type.
    headings = re.findall(r"^#{2,6} (\S+)$", api_text, re.M)
    for name in PROTO_TYPE.findall(proto_text):
        if not any(h == name or h.endswith("." + name) for h in headings):
            errors.append(f"gen/api.md has no heading for {name}")

    capacity_csv = ROOT / "pathvector-stress" / "results" / "capacity.csv"
    with capacity_csv.open(encoding="utf-8", newline="") as f:
        csv_rows = sum(1 for _ in csv.reader(f)) - 1
    capacity = GEN / "capacity.md"
    rows = []
    if capacity.exists():
        rows = [
            line
            for line in capacity.read_text(encoding="utf-8").splitlines()
            if line.startswith("| ") and not line.startswith("| Scenario ")
        ]
    if len(rows) != csv_rows:
        errors.append(f"gen/capacity.md has {len(rows)} rows, capacity.csv {csv_rows}")
    return errors


class _HtmlLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        for key in ("href", "src"):
            if attrs.get(key):
                self.links.append(attrs[key])


def html_checks() -> list:
    """Every relative link and asset in the built site resolves to a file, and
    every #fragment to an id there. Source-level checks cannot see what mdBook
    does to a link (it once turned README.md into a README.html that did not
    exist). Skipped when the book has not been built."""
    site = ROOT / "docs" / "book" / "html"
    if not site.is_dir():
        return []
    parsed = {}

    def parse(path):
        if path not in parsed:
            parser = _HtmlLinks()
            parser.feed(path.read_text(encoding="utf-8", errors="replace"))
            parsed[path] = parser
        return parsed[path]

    errors = []
    for page in sorted(site.rglob("*.html")):
        if page.name in ("print.html", "404.html"):
            continue  # every page again; and links absolute to the site root
        for link in parse(page).links:
            if re.match(r"^([a-z][a-z0-9+.-]*:|//|/)", link):
                continue
            path, _, fragment = unquote(link).partition("#")
            target = (page.parent / path).resolve() if path else page
            if target.is_dir():
                target = target / "index.html"
            name = page.relative_to(site)
            if not target.exists():
                errors.append(f"site {name}: {link} does not exist")
            elif fragment and target.suffix == ".html" and fragment not in parse(target).ids:
                errors.append(f"site {name}: {link} has no id #{fragment}")
    return errors


def figure_checks() -> list:
    sources = ""
    for name in RESULT_SOURCES:
        path = ROOT / name
        for file in sorted(path.rglob("*")) if path.is_dir() else [path]:
            if file.is_file():
                sources += file.read_text(encoding="utf-8")
    errors = []
    for line in PERFORMANCE_PAGE.read_text(encoding="utf-8").splitlines():
        if INCLUDE.search(line):
            continue
        for figure in DECIMAL.findall(line):
            if not re.search(rf"(?<![\d.]){re.escape(figure)}(?!\d)", sources):
                errors.append(
                    f"{PERFORMANCE_PAGE.relative_to(ROOT)} states {figure}, "
                    "which no result file contains"
                )
    return errors


def include_errors(page: Path, target: str) -> list:
    """An `{{#include path[:anchor or lines]}}` whose file or anchor is missing.

    mdBook only logs a missing include and builds the page without it, so a
    page that quotes a repository file (the containerlab tutorial quotes
    lab/) would silently lose the quote when the file moves.
    """
    path, _, selector = target.partition(":")
    file = (page.parent / path).resolve()
    name = page.relative_to(ROOT)
    if not file.is_file():
        return [f"{name}: includes missing file {path!r}"]
    anchor = selector.split(":")[0]
    if anchor and not anchor.isdigit():
        if f"ANCHOR: {anchor}" not in file.read_text(encoding="utf-8"):
            return [f"{name}: no ANCHOR: {anchor} in {path}"]
    return []


def main() -> int:
    errors = []
    pages = sorted(BOOK.rglob("*.md"))
    if not pages:
        print(f"no pages under {BOOK}", file=sys.stderr)
        return 1
    recipes = {
        m.group(1)
        for line in (ROOT / "Justfile").read_text(encoding="utf-8").splitlines()
        if (m := RECIPE.match(line))
    }
    anchor_cache = {}
    book_text = ""
    # A page included into another is read in that page's place, so its
    # relative links resolve from there.
    included_in = {}
    for page in pages:
        for target in INCLUDE.findall(page.read_text(encoding="utf-8")):
            included_in[(page.parent / target).resolve()] = page

    for page in pages:
        text = page.read_text(encoding="utf-8")
        book_text += text + "\n"
        name = page.relative_to(ROOT)
        # mdBook 0.5 renders a chapter's README.md as index.html but rewrites
        # links to it as README.html, which does not exist on the site.
        if page.name == "README.md":
            errors.append(f"{name}: name the page index.md; mdBook breaks links to README.md")
        for match in REPO_LINK.finditer(text):
            path, anchor = match.group(1).rstrip("/"), match.group(2)
            target = ROOT / path
            if not target.exists():
                errors.append(f"{name}: link to missing repository path {path!r}")
                continue
            if anchor and target.suffix == ".md":
                if target not in anchor_cache:
                    anchor_cache[target] = anchors(target)
                if anchor not in anchor_cache[target]:
                    errors.append(f"{name}: no heading #{anchor} in {path}")
        for target in INCLUDE.findall(text):
            errors += include_errors(page, target)
        base = included_in.get(page.resolve(), page)
        for match in BOOK_LINK.finditer(text):
            path, anchor = match.group(1), match.group(2)
            target = (base.parent / path).resolve() if path else page
            if not target.exists():
                errors.append(f"{name}: link to missing page {path!r}")
                continue
            if anchor:
                if target not in anchor_cache:
                    anchor_cache[target] = anchors(target)
                if anchor not in anchor_cache[target]:
                    errors.append(f"{name}: no heading #{anchor} in {path or page.name}")
        for fragment in code_fragments(text):
            for match in JUST_USE.finditer(fragment):
                if match.group(1) not in recipes:
                    errors.append(f"{name}: `just {match.group(1)}` is not a Justfile recipe")

    ci = ROOT / ".github" / "workflows" / "ci.yml"
    for line in ci.read_text(encoding="utf-8").splitlines():
        match = CI_CARGO_RUN.match(line)
        if match and match.group(1).strip() not in book_text:
            errors.append(f"ci.yml runs `{match.group(1).strip()}`, which the book does not quote")

    errors += generated_checks(pages, included_in)
    errors += figure_checks()
    errors += html_checks()

    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"docs ok: {len(pages)} pages, {len(recipes)} recipes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
