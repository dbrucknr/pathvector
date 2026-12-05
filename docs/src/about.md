# About this book

The book is built with [mdBook](https://rust-lang.github.io/mdBook/) from
`docs/` (`docs/book.toml`, pages in `docs/src/`). It is static HTML, published
at <https://dbrucknr.github.io/pathvector/> on every merge to `main` that
changes it.

## Viewing and building

```sh
cargo install mdbook --version 0.5.4 --locked
cargo install mdbook-linkcheck2 --version 0.13.0 --locked   # optional locally
just docs-serve               # live preview at http://localhost:3000
just docs-build               # build and check, as CI does
```

Both recipes first run `./scripts/gen-docs.py`, which writes the rendered
pages into `docs/src/gen/` (not committed); `mdbook` alone fails without them.
With `mdbook-linkcheck2` installed, the HTML goes to `docs/book/html/` and the
build fails on a broken link between pages; without it, `docs/book/` holds the
HTML and links are not checked. CI's Book job installs both at the versions
above and runs every check.

## Written and rendered pages

Facts live in one place. Pages are of two kinds:

- **Written pages** explain, guide and link: Start here, the glossary, the BGP
  chapter, How pathvector works, the developer and deployment guides, the
  command reference. They link to the repository's own documents for
  configuration, architecture, decisions, readiness and test strategy instead
  of copying them.
- **Rendered pages** are built from repository files each time the book is
  built, and say so at the top: the RFC compliance tables (`RFC_REQUIREMENTS.md`,
  each crate's `RFC.md`, `RFC_AUDIT.md`), the recorded performance results and
  `capacity.csv`, and the gRPC reference (`proto/`). Edit the source file, never
  the page. A rendered page's "suggest an edit" button points at a file that
  does not exist; use the link in its banner.

Commands are quoted from their source (the `Justfile`, `ci.yml`, a binary's
`--help`) and checked by running them before they are added. When a recipe or
CI step changes, change this book in the same pull request.

## Checks

| Check | Catches |
|---|---|
| `mdbook build docs` with `mdbook-linkcheck2` | A link to a book page that does not exist |
| `scripts/check-docs.py`: links | A link to `github.com/dbrucknr/pathvector/blob/main/<path>` or `tree/main/<path>` whose file is not in the repository, or whose `#anchor` is not a heading of that file; a link between book pages whose `#anchor` is not a heading there |
| `scripts/check-docs.py`: commands | A `just <recipe>` the `Justfile` does not define; a single-line `cargo` command in `ci.yml` the book does not quote verbatim |
| `scripts/check-docs.py`: rendered pages | A page missing from `SUMMARY.md`; a crate `RFC.md` without its page; an API reference without a row for every `rpc` or a heading for every message and enum; a capacity page whose row count differs from `capacity.csv` |
| `scripts/check-docs.py`: built site | A relative link or asset in `docs/book/html` that does not resolve to a file, or a `#fragment` with no matching id (mdBook renders a chapter's `README.md` as `index.html` but links to it as `README.html`, so chapter pages are named `index.md`) |
| `scripts/check-docs.py`: includes | An `{{#include}}` whose file is missing, or whose named anchor is not an `ANCHOR:` in that file (mdBook only logs a missing include and builds the page without it) |
| `scripts/check-docs.py`: figures | A decimal figure in the performance page's own text that no result file contains |
| `scripts/gen-docs.py` | A source the book renders that is missing, has lost the section the performance page includes, or contains text mdBook would read as a directive; a proto statement it cannot parse |
