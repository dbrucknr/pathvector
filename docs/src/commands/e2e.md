# End-to-end tests (Docker)

The e2e suite runs ironbgpd and real peers (GoBGP, BIRD, FRR, and purpose-built
mock peers) as Docker containers, one isolated bridge network per test. The
scenario tables, with the RFC clause each test proves, are in
[TESTING.md, End-to-end tests](https://github.com/dbrucknr/ironbgp/blob/main/TESTING.md#end-to-end-tests).
Docker must be running.

## The whole suite

| Command | What it does / when |
|---|---|
| `just e2e` | Builds every image (`just e2e-images`), runs `cargo clippy -p ironbgp-e2e --all-targets -- -D warnings`, then `cargo nextest run -p ironbgp-e2e --test-threads 8` |
| `just e2e-images` | Only builds the images, tagged `IRONBGP_E2E_IMAGE_TAG` (default `latest`). Idempotent; the Docker layer cache keeps it fast |
| `just e2e-image-ids` | Prints the ID of each image under that tag; `just e2e` runs it before the suite |
| `cargo nextest run -p ironbgp-e2e --test-threads 4` | The suite as CI runs it, once the images exist |

**Rebuild the image after changing daemon code.** The tests run whatever
`ironbgp-e2e:latest` holds; a stale image silently ignores new
`#[serde(default)]` config fields and is the usual cause of confusing e2e
failures. `just e2e` rebuilds for you; a bare `cargo nextest run` does not.

## One file or one test

| Command | What it does |
|---|---|
| `cargo nextest list -p ironbgp-e2e --test origination` | Test names in `tools/ironbgp-e2e/tests/origination.rs` |
| `cargo nextest run -p ironbgp-e2e --test origination` | One test file |
| `cargo nextest run -p ironbgp-e2e --test origination originated_route_appears_in_rib` | One test |
| `NEXTEST_RETRIES=0 cargo nextest run -p ironbgp-e2e --test <file> --no-fail-fast` | No retries, so a flaky pass cannot hide a failure. `ironbgp-e2e` otherwise gets 2 retries for a known host-port race (`.config/nextest.toml`) |

## Against images of your own

The e2e images are tagged `latest` by default, and those tags are shared by
every checkout on the machine: another worktree's `just e2e-images` replaces
them under your run, and your test then runs that worktree's binary. For a
result you will cite, or when several worktrees run e2e at once, give the run
a tag of its own with `IRONBGP_E2E_IMAGE_TAG`. The Justfile's image recipes
tag what they build with it, and the harness starts every image (ironbgpd,
GoBGP, BIRD, FRR and each mock peer) under it:

```sh
export IRONBGP_E2E_IMAGE_TAG="lane-$(git rev-parse --short HEAD)"
just e2e-images
just e2e-image-ids      # record the image IDs with the result
NEXTEST_RETRIES=0 cargo nextest run -p ironbgp-e2e --test unknown_transitive_attribute --no-fail-fast
```

Each test also logs the ID of every image it resolves, as
`ironbgp-e2e: image <name:tag> is sha256:… <created>`, in its captured
output (shown for a failed test, or with `--no-capture`).

One image can be replaced on its own with its variable, `name:tag` or a bare
`name` that takes the run's tag: `IRONBGP_E2E_DAEMON_IMAGE` for ironbgpd, and
`IRONBGP_E2E_GOBGPD_IMAGE`, `IRONBGP_E2E_BIRD_IMAGE`, `IRONBGP_E2E_FRR_IMAGE`,
`IRONBGP_E2E_MOCK_RTR_IMAGE` and `IRONBGP_E2E_MOCK_BGP_<KIND>_IMAGE` for the
others (the full list is `IMAGES` in `tools/ironbgp-e2e/src/images.rs`):

```sh
tag="ironbgp-e2e-$(git rev-parse --short HEAD):latest"
docker build --target ironbgpd -f tools/ironbgp-e2e/Dockerfile.ironbgpd -t "$tag" .
IRONBGP_E2E_DAEMON_IMAGE="$tag" NEXTEST_RETRIES=0 \
  cargo nextest run -p ironbgp-e2e --test originated_next_hop_receivers --no-fail-fast
```

The same variable runs a new test against an older daemon, which is how a
negative control is shown: build `main` (or the commit before a fix) into its
own tag and check that the test fails there.

## Manual inspection

| Command | What it does |
|---|---|
| `just e2e-up` | Starts the `tools/ironbgp-e2e/docker-compose.yml` environment (GoBGP and ironbgpd) in the background |
| `just e2e-logs` | Follows its logs |
| `just e2e-down` | Stops and removes it |

## Without Docker: local interop

GoBGP and ironbgpd as local processes, on non-privileged ports, using the
repository's `gobgp.toml` and `config.toml`. On macOS first run
`sudo ifconfig lo0 alias 127.0.0.2 up`.

| Command | What it does |
|---|---|
| `just gobgp-up` | Terminal 1: `gobgpd -f gobgp.toml` |
| `just dev` | Terminal 2: ironbgpd on `config.toml` with debug logging (BGP 1180, gRPC 50052) |
| `just exchange` | Terminal 3: a scripted announce/withdraw exchange between the two |
| `just ironbgp <args>` | Any CLI command against that daemon, e.g. `just ironbgp peer list` |
