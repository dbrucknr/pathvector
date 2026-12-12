# Justfile recipes

`just --list` prints these with the comment above each recipe; the `Justfile`
itself explains the reasons behind each one. Install `just` with
`cargo install just`. Arguments after a recipe name are passed through where
the recipe takes `*args`.

CI does not call `just` except in the fuzz job: its jobs run the underlying
commands, which the pages in this chapter quote exactly.

## Standard suite

| Recipe | Runs |
|---|---|
| `just ci` | `check-test-bins`, `test`, `lint`, `lint-linux`, `fmt-check`, `doc`, `msrv`, in that order. Not e2e |
| `just check-test-bins` | `./scripts/check-test-bins.sh` |
| `just test` | `cargo nextest run --workspace --exclude ironbgp-e2e`, then the doctests |
| `just msrv` | The same on Rust 1.88, in `target/msrv` |
| `just lint` | CI's workspace clippy command |
| `just lint-linux` | That clippy in a `linux/amd64` `rust:1.88-slim` container |
| `just fmt-check` | `cargo fmt --check` |
| `just doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` |
| `just deny` | `cargo deny --locked check`, for the workspace and the fuzz crate (CI's Supply chain job; needs cargo-deny) |
| `just semver` | `cargo semver-checks` on the crates published on crates.io (CI's Semver job; needs cargo-semver-checks) |
| `just docs-build` | `./scripts/gen-docs.py`, `mdbook build docs`, then `./scripts/check-docs.py` (this book) |
| `just docs-serve` | `./scripts/gen-docs.py`, then `mdbook serve docs --open` |
| `just install-hooks` | Points `core.hooksPath` at `.githooks/`, whose pre-push hook runs `just e2e` (skip with `git push --no-verify`) |

## End-to-end

| Recipe | Runs |
|---|---|
| `just e2e` | `e2e-images`, `e2e-image-ids`, the `ironbgp-e2e` clippy, then the suite with 8 threads |
| `just e2e-images` | Builds the GoBGP, ironbgpd, BIRD, FRR and every mock-peer image, tagged `IRONBGP_E2E_IMAGE_TAG` (default `latest`) |
| `just e2e-up` / `just e2e-logs` / `just e2e-down` | The `tools/ironbgp-e2e/docker-compose.yml` environment |

## Local interop

| Recipe | Runs |
|---|---|
| `just gobgp-up` | `gobgpd -f gobgp.toml` |
| `just dev` | ironbgpd on `config.toml` with debug logging |
| `just ironbgp <args>` | The CLI against the `just dev` daemon (`http://127.0.0.1:50052`) |
| `just dashboard` | The TUI against the same daemon |
| `just exchange` | `./scripts/exchange.sh`, a scripted exchange once both are up |

## Benchmarks and harnesses

| Recipe | Runs |
|---|---|
| `just capacity <args>` | Release build, then `./target/release/capacity <args>` |
| `just headtohead-images` | Builds the BIRD and GoBGP images and pulls FRR for `headtohead` and `capacity` |
| `just headtohead <mrt> <args>` | Those images, a release build, then `./target/release/headtohead --mrt <mrt> <args>` |
| `just mrt <mrt> [runs]` | Release build, ironbgpd on port 1179, the MRT replayer; with `runs` > 1, median, minimum and maximum |
| `just loadtest <mrt> <args>` | Release build, then `./target/release/loadtest --mrt <mrt> <args>` |
| `just equivalence <mrt> [ref] <args>` | Builds `ref` (default `main`) in a temporary worktree and this tree, then compares them |
| `just soak <args>` | Release build, then `./target/release/soak <args>` (smoke by default) |
| `just stress` / `just stress-release` | The older synthetic origination harness, debug or release |

## Fuzzing

| Recipe | Runs |
|---|---|
| `just fuzz-build` | Compiles every fuzz target |
| `just kani` | `cargo kani -p ironbgp-types -p ironbgp-session`: the Kani proofs (needs Kani 0.68.0) |
| `just fuzz-smoke` | Every target for 60 s (CI) |
| `just fuzz-framing` / `just fuzz-message` / `just fuzz-rtr-pdu` | One target until Ctrl-C; an optional argument names the corpus directory |
