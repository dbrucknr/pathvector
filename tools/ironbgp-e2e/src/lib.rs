//! Test harness for ironbgp end-to-end tests.
//!
//! Each test creates a [`Harness`], which:
//!
//! 1. Creates an isolated Docker bridge network for this test.
//! 2. Starts a `gobgpd` container on that network, listening for BGP on
//!    port 179 (the standard well-known port — privileged inside a container).
//! 3. Inspects the container to learn gobgpd's IP on the network.
//! 4. Starts an `ironbgpd` container on the same network, configured to
//!    dial gobgpd's IP on port 179.
//! 5. Polls [`IronbgpClient::get_peer`] until the session reaches
//!    `Established`.
//!
//! **Why Docker containers (not native subprocesses)?**
//!
//! GoBGP's upstream releases only ship Linux binaries; there are no macOS
//! prebuilts.  Running both services as containers on the same Docker bridge
//! network means BGP traffic is **container-to-container** — it never touches
//! the macOS Docker Desktop TCP proxy that was causing OPENCONFIRM to stall.
//! Only ironbgpd's gRPC management port is mapped to the host (for
//! [`IronbgpClient`]), and HTTP/2 is unaffected by the proxy.
//!
//! **Image names**
//!
//! `just e2e` builds four images before running the suite:
//! - `ironbgp-gobgpd-test:latest` — GoBGP from `e2e/Dockerfile`
//! - `ironbgp-bird-test:latest`   — BIRD from `e2e/Dockerfile.bird`
//! - `ironbgp-frr-test:latest`    — FRRRouting from `e2e/Dockerfile.frr`
//! - `ironbgp-e2e:latest`         — ironbgpd from `e2e/Dockerfile.ironbgpd`

#![forbid(unsafe_code)]

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use ironbgp_client::{
    DaemonClient, IronbgpClient,
    types::{Route, SessionState},
};
use tempfile::NamedTempFile;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HealthWaitStrategy},
    runners::AsyncRunner,
};

// ── Docker image names ────────────────────────────────────────────────────────

/// GoBGP image built by `just e2e` from `e2e/Dockerfile`.
pub const GOBGPD_IMAGE: &str = "ironbgp-gobgpd-test";

/// ironbgpd image built by `just e2e` from `e2e/Dockerfile.ironbgpd`.
pub const IRONBGPD_IMAGE: &str = "ironbgp-e2e";

/// The ironbgpd image the harnesses run: [`IRONBGPD_IMAGE`]`:latest`, or
/// the `name:tag` that `IRONBGP_E2E_DAEMON_IMAGE`
/// ([`receiving_next_hop::DAEMON_IMAGE_VARIABLE`]) names, so that a run can
/// use an image of its own while other runs rebuild the shared tag.
pub fn ironbgpd_image() -> GenericImage {
    let named = std::env::var(receiving_next_hop::DAEMON_IMAGE_VARIABLE).ok();
    let (name, tag) = named
        .as_deref()
        .and_then(|image| image.rsplit_once(':').filter(|(_, tag)| !tag.contains('/')))
        .map_or_else(
            || {
                (
                    named.clone().unwrap_or_else(|| IRONBGPD_IMAGE.to_owned()),
                    "latest".to_owned(),
                )
            },
            |(name, tag)| (name.to_owned(), tag.to_owned()),
        );
    GenericImage::new(name, tag)
}

/// The `name:tag` that `docker run` starts for `image`: `image:latest`, except
/// that [`IRONBGPD_IMAGE`] is replaced by the image
/// `IRONBGP_E2E_DAEMON_IMAGE` names, as [`ironbgpd_image`] does. Without
/// this, the harnesses that start containers with `docker run` ran the shared
/// `latest` image whatever the variable said.
fn image_reference(image: &str) -> String {
    let named = (image == IRONBGPD_IMAGE)
        .then(|| std::env::var(receiving_next_hop::DAEMON_IMAGE_VARIABLE).ok())
        .flatten();
    match named {
        Some(named)
            if named
                .rsplit_once(':')
                .is_some_and(|(_, tag)| !tag.contains('/')) =>
        {
            named
        }
        Some(named) => format!("{named}:latest"),
        None => format!("{image}:latest"),
    }
}

/// Mock RTR server image built by `just e2e` from `e2e/Dockerfile.mock-rtr`,
/// used by [`RpkiHarness`]. See `src/bin/mock_rtr_server.rs` for the fixed
/// ROA scenario it serves.
pub const MOCK_RTR_IMAGE: &str = "ironbgp-mock-rtr-test";

/// Mock BGP peer image built by `just e2e` from
/// `e2e/Dockerfile.mock-bgp-peer`, used by [`RoleHarness`]. See
/// `src/bin/mock_bgp_peer.rs` for the fixed RFC 9234 leak scenario it sends.
pub const MOCK_BGP_PEER_IMAGE: &str = "ironbgp-mock-bgp-peer-test";

/// Mock BGP dialer image built by `just e2e` from
/// `e2e/Dockerfile.mock-bgp-dialer`, used by [`Ipv6AcceptHarness`]. See
/// `src/bin/mock_bgp_dialer.rs` — the mirror image of `mock_bgp_peer`, dials
/// out instead of listening.
pub const MOCK_BGP_DIALER_IMAGE: &str = "ironbgp-mock-bgp-dialer-test";

/// Mock adversarial BGP peer image built by `just e2e` from
/// `e2e/Dockerfile.mock-bgp-fault-peer`, used by [`FaultInjectionHarness`].
/// See `src/bin/mock_bgp_fault_peer.rs` for the full scenario list — the
/// scenario to run is selected at container-start time via `.with_cmd(...)`.
pub const MOCK_BGP_FAULT_PEER_IMAGE: &str = "ironbgp-mock-bgp-fault-peer-test";

/// Mock BGP peer image that both listens *and* dials, built by `just e2e`
/// from `e2e/Dockerfile.mock-bgp-collision-peer`, used by
/// [`CollisionHarness`]. See `src/bin/mock_bgp_collision_peer.rs` for the
/// full scenario list.
pub const MOCK_BGP_COLLISION_PEER_IMAGE: &str = "ironbgp-mock-bgp-collision-peer-test";

/// GracefulRestart-capable BGP peer built by `just e2e-images` from
/// `e2e/Dockerfile.ironbgpd`'s `mock-bgp-gr-peer` stage, used by
/// [`SelectionDeferralHarness`].
pub const MOCK_BGP_GR_PEER_IMAGE: &str = "ironbgp-mock-bgp-gr-peer-test";

/// Unrecognized-transitive-attribute relay pair built by `just e2e-images`
/// from `e2e/Dockerfile.ironbgpd`'s `mock-bgp-attr-peer` stage, used by
/// [`UnknownTransitiveAttrHarness`]. See `src/bin/mock_bgp_attr_peer.rs` for
/// the `source`/`observer` role selected at container-start time via
/// `.with_cmd([role])`.
pub const MOCK_BGP_ATTR_PEER_IMAGE: &str = "ironbgp-mock-bgp-attr-peer-test";

/// RFC 6793 §4 / RFC 5065 AS4_PATH confederation-stripping relay pair built
/// by `just e2e-images` from `e2e/Dockerfile.ironbgpd`'s
/// `mock-bgp-as4path-peer` stage, used by [`As4PathConfedHarness`]. See
/// `src/bin/mock_bgp_as4path_peer.rs` for the `confed-source`/
/// `two-byte-observer` role selected at container-start time via
/// `.with_cmd([role])`.
pub const MOCK_BGP_AS4PATH_PEER_IMAGE: &str = "ironbgp-mock-bgp-as4path-peer-test";

// ── Fixed container-internal ports ───────────────────────────────────────────

/// BGP listen port inside the gobgpd container.
pub const GOBGPD_BGP_PORT: u16 = 179;

/// RTR listen port inside the mock RTR server container (RFC 8210 default).
pub const MOCK_RTR_PORT: u16 = 3323;

/// gRPC management port inside the ironbgpd container.
pub const IRONBGPD_GRPC_PORT: u16 = 51_200;

/// Prometheus metrics port inside the ironbgpd container, used by
/// [`MetricsHarness`]. Distinct from the gRPC port range so both can be
/// published to the host simultaneously.
pub const IRONBGPD_METRICS_PORT: u16 = 51_300;

/// Health endpoint port inside the ironbgpd container, the image's default
/// `IRONBGP_HEALTH_PORT`, so that [`Harness`]'s containers report healthy
/// only once `/readyz` does.
pub const IRONBGPD_HEALTH_PORT: u16 = 9180;

/// The `[daemon]` line every fixture here needs to be reachable from the test
/// process: the management API listens on loopback by default, and a mapped
/// port arrives on the container's network interface. Plaintext and
/// unauthenticated, which only suits a throwaway container;
/// [`ManagementTlsHarness`] covers the secured listener.
const MANAGEMENT_OVER_MAPPED_PORT: &str =
    r#"management = { address = "0.0.0.0", allow_insecure = true }"#;

// ── Port / ID allocation ──────────────────────────────────────────────────────

/// Per-test unique ID — used to name Docker networks and containers, so
/// concurrent (or back-to-back) tests do not collide on a name. Subnets are
/// not derived from it: see [`subnet`].
///
/// This is a per-*process* counter, which matters: nextest runs many test
/// binaries concurrently as separate OS processes (unlike `cargo test`,
/// which runs one integration-test binary at a time), so each process gets
/// its own independent copy of this static, all starting at 0. Without the
/// PID-based offset in `alloc_test_id` below, two concurrently-running test
/// binaries would both allocate test_id 0 and collide on the same Docker
/// network name / subnet — this happened in practice switching to nextest.
static NEXT_TEST_ID: AtomicU32 = AtomicU32::new(0);

pub fn alloc_test_id() -> u32 {
    let counter = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
    // Fold in the OS PID (unique among concurrently-running processes on
    // this host) so different *processes* get disjoint id sequences instead
    // of every process starting at the same 0, 1, 2, ... Multiplying by a
    // large odd constant before XOR-ing spreads the PID across the full u32
    // range. XOR with a
    // fixed per-process value is a bijection, so sequential counter values
    // within one process (0, 1, 2, ...) still map to distinct ids — only
    // the mapping is process-specific, not the guarantee of within-process
    // uniqueness.
    let pid_component = std::process::id().wrapping_mul(2_654_435_761);
    pid_component ^ counter
}

/// Asks the OS for a genuinely free TCP port by binding to port 0 and
/// reading back what the kernel assigned, then immediately releasing it.
///
/// This replaced a static incrementing counter for the same reason
/// `alloc_test_id` now folds in the PID: a counter that always starts at
/// 51_200 (or 59_300) in every process nextest spawns guarantees a
/// collision the moment two test binaries run concurrently — this happened
/// in practice ("port is already allocated" in CI). Querying the OS's live
/// port table instead means two concurrent processes essentially never get
/// told the same port. There's a small window between this check and
/// Docker actually binding the port where another process could grab it —
/// an accepted, standard tradeoff for this pattern (the same one used by
/// most "give me a free port" test helpers); a collision here is now a
/// rare, transient race rather than a guaranteed failure.
fn alloc_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("OS must be able to bind an ephemeral port")
        .local_addr()
        .expect("bound socket must have a local address")
        .port()
}

#[must_use]
pub fn alloc_grpc_port() -> u16 {
    alloc_free_port()
}

#[must_use]
pub fn alloc_metrics_port() -> u16 {
    alloc_free_port()
}

// ── Binary / workspace paths ──────────────────────────────────────────────────

/// Returns the workspace root (two levels above `tools/ironbgp-e2e/`).
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("tools/ironbgp-e2e/ must be inside a workspace")
        .to_owned()
}

/// Resolves the path to the `target/` directory, honouring `CARGO_TARGET_DIR`.
fn target_dir() -> PathBuf {
    std::env::var("CARGO_TARGET_DIR")
        .map_or_else(|_| workspace_root().join("target"), PathBuf::from)
}

/// Resolves the path to the `ironbgpd` binary built by the host toolchain.
///
/// Used only to verify that the binary was built before Docker image creation.
#[must_use]
pub fn daemon_binary() -> PathBuf {
    target_dir().join("debug").join("ironbgpd")
}

// ── Docker network management ─────────────────────────────────────────────────

pub mod receiving_next_hop;
pub mod subnet;

pub use subnet::{Subnet, SubnetPool};

/// A Docker bridge network that is removed on drop.
///
/// Placed **last** in [`Harness`] so it is dropped after the containers that
/// use it.
pub struct DockerNetwork {
    name: String,
    subnet: Option<Subnet>,
}

/// Runs `docker network create` with `args` and then `name`; `Err` is what
/// Docker said.
fn docker_network_create(args: &[&str], name: &str) -> Result<(), String> {
    let output = Command::new("docker")
        .args(["network", "create"])
        .args(args)
        .arg(name)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run docker: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} ({})",
            String::from_utf8_lossy(&output.stderr).trim(),
            output.status
        ))
    }
}

impl DockerNetwork {
    /// Create a new Docker bridge network with the given name, on a subnet
    /// Docker chooses.
    ///
    /// # Panics
    ///
    /// Panics with Docker's message if `docker network create` fails.
    #[must_use]
    pub fn create(name: String) -> Self {
        docker_network_create(&[], &name)
            .unwrap_or_else(|e| panic!("docker network create {name} failed: {e}"));
        Self { name, subnet: None }
    }

    /// Create a Docker bridge network on a subnet of `pool` that no other
    /// network has, so that container addresses can be chosen in it
    /// ([`DockerNetwork::subnet`]) before the containers start. An IPv6 pool
    /// makes an `--ipv6` network: its containers also get link-local
    /// (`fe80::`) addresses, which the IPv6 next-hop tests need.
    ///
    /// Docker refuses a subnet that overlaps another network's, from this
    /// process or any other, and only that refusal is answered by trying
    /// another subnet (see [`subnet`]).
    ///
    /// # Panics
    ///
    /// Panics with Docker's message if `docker network create` fails for any
    /// other reason, or if every subnet tried overlaps.
    #[must_use]
    pub fn create_in(name: String, pool: SubnetPool) -> Self {
        Self::create_in_from(name, pool, subnet::first_index())
    }

    /// [`DockerNetwork::create_in`], trying the pool's subnet at index `start`
    /// first.
    ///
    /// # Panics
    ///
    /// As [`DockerNetwork::create_in`].
    #[must_use]
    pub fn create_in_from(name: String, pool: SubnetPool, start: u32) -> Self {
        let (subnet, ()) = subnet::allocate(pool, start, |subnet| {
            let cidr = subnet.cidr();
            let mut args = vec!["--subnet", &cidr];
            if pool.is_ipv6() {
                args.insert(0, "--ipv6");
            }
            docker_network_create(&args, &name)
        })
        .unwrap_or_else(|e| panic!("docker network create {name} failed: {e}"));
        Self {
            name,
            subnet: Some(subnet),
        }
    }

    /// The network name — pass to `docker run --network`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The subnet the network was created on.
    ///
    /// # Panics
    ///
    /// If Docker chose it ([`DockerNetwork::create`]).
    #[must_use]
    pub fn subnet(&self) -> Subnet {
        self.subnet
            .unwrap_or_else(|| panic!("network {} was given no subnet", self.name))
    }
}

// ── Raw-CLI container guard ───────────────────────────────────────────────────

/// RAII guard for a Docker container started via the CLI (not testcontainers).
///
/// The container is forcibly removed (`docker rm -f`) when this guard drops.
/// Unlike [`ContainerAsync`], this supports options that testcontainers does
/// not expose — in particular `--ip` (fixed IP assignment on a custom subnet)
/// and `--cap-add` (Linux capability grants needed for `TCP_MD5SIG`).
pub struct ContainerGuard(pub String);

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok();
    }
}

impl Drop for DockerNetwork {
    /// Removes the network, and with it the hold on its subnet.
    ///
    /// A container started through testcontainers is removed in the
    /// background when it is dropped, so the network can still have it
    /// attached for a moment: that refusal is tried again, briefly. Any
    /// failure is reported, since the network left behind keeps its subnet.
    fn drop(&mut self) {
        const TRIES: u32 = 20;
        for attempt in 1..=TRIES {
            let output = Command::new("docker")
                .args(["network", "rm", &self.name])
                .stdin(Stdio::null())
                .output();
            let said = match output {
                Ok(output) if output.status.success() => return,
                Ok(output) => String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                Err(e) => format!("cannot run docker: {e}"),
            };
            if !said.contains("active endpoints") || attempt == TRIES {
                eprintln!(
                    "docker network rm {} failed; the network and its subnet are left: {said}",
                    self.name
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

// ── Container IP lookup ───────────────────────────────────────────────────────

/// Returns the IP address assigned to `container_id` on `network`.
///
/// Runs `docker inspect` synchronously and parses the `IPAddress` field.
/// This is a quick, one-shot CLI call so blocking is acceptable.
///
/// # Panics
///
/// Panics if `docker inspect` fails or the output is not a valid IPv4 address.
#[must_use]
pub fn container_network_ip(container_id: &str, network: &str) -> Ipv4Addr {
    let fmt = format!(r#"{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}"#);
    let output = Command::new("docker")
        .args(["inspect", container_id, "--format", &fmt])
        .output()
        .expect("docker inspect");
    let ip_str = std::str::from_utf8(&output.stdout)
        .expect("docker inspect output is UTF-8")
        .trim()
        .to_owned();
    ip_str
        .parse()
        .unwrap_or_else(|_| panic!("docker inspect returned non-IPv4 address: {ip_str:?}"))
}

/// Returns the global-scope IPv6 address assigned to `container_id` on
/// `network`.
///
/// Only meaningful for a network created with [`DockerNetwork::create_in`]
/// on an IPv6 pool ([`SubnetPool::ULA`]): Docker assigns a routable address in that
/// subnet (`GlobalIPv6Address`) in addition to the kernel-autoconfigured
/// `fe80::` link-local address that every container on an `--ipv6` bridge
/// gets regardless of subnet config (see [`Harness::gobgp_link_local_v6`]).
/// Use this address (not the link-local one) as a peer's transport address —
/// dialing a link-local destination requires a zone/interface index that a
/// plain `TcpStream::connect` can't express.
///
/// # Panics
///
/// Panics if `docker inspect` fails or the output is not a valid IPv6 address.
#[must_use]
pub fn container_network_ipv6(container_id: &str, network: &str) -> Ipv6Addr {
    let fmt = format!(r#"{{{{(index .NetworkSettings.Networks "{network}").GlobalIPv6Address}}}}"#);
    let output = Command::new("docker")
        .args(["inspect", container_id, "--format", &fmt])
        .output()
        .expect("docker inspect");
    let ip_str = std::str::from_utf8(&output.stdout)
        .expect("docker inspect output is UTF-8")
        .trim()
        .to_owned();
    ip_str
        .parse()
        .unwrap_or_else(|_| panic!("docker inspect returned non-IPv6 address: {ip_str:?}"))
}

// ── Config generation ─────────────────────────────────────────────────────────

/// Writes the gobgpd config file for the test container.
///
/// The container uses port 179 (default; no `port =` key needed).
/// gRPC defaults to `0.0.0.0:50051` which is accessible via `docker exec`.
/// Two dynamic-neighbor prefixes are configured — `0.0.0.0/0` and `::/0` —
/// so GoBGP accepts a dial-in from ironbgpd regardless of which address
/// family the connection arrives over; this is what lets a native-IPv6-
/// transport session (see `container_network_ipv6`) reach Established
/// alongside every existing IPv4-transport test using this same config.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  # RFC 4724: enable graceful restart so GoBGP sends End-of-RIB markers
  # after its initial table dump.  ironbgpd parses but defers the stale-
  # route timer; enabling this on GoBGP's side is harmless for all tests.
  [peer-groups.graceful-restart.config]
    enabled      = true
    restart-time = 120

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv6-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "::/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp config");
    f
}

/// Like [`write_gobgp_config`] but with a configurable local AS.
///
/// Needed whenever a test topology has ironbgpd re-advertise a route
/// between two GoBGP peers: if both peers ran the hardcoded AS 65001,
/// the receiving peer's own AS_PATH loop-prevention would (correctly, per
/// RFC 4271 §9.1.2) discard the re-advertised route, since the AS_PATH
/// already contains 65001 from the originating hop.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_with_as(as_number: u32) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp config");
    write!(
        f,
        r#"
[global.config]
  as        = {as_number}
  router-id = "1.0.0.1"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  # RFC 4724: enable graceful restart so GoBGP sends End-of-RIB markers
  # after its initial table dump.  ironbgpd parses but defers the stale-
  # route timer; enabling this on GoBGP's side is harmless for all tests.
  [peer-groups.graceful-restart.config]
    enabled      = true
    restart-time = 120

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv6-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp config with custom AS");
    f
}

/// Like [`write_gobgp_config`] but with a configurable `restart-time`.
///
/// Use a short `restart_secs` (e.g. `10`) for Phase 2 tests so the GR window
/// expires quickly without waiting the full 120 s default.
///
/// Graceful Restart is enabled per address family (`mp-graceful-restart`) as
/// well as globally: GoBGP lists only the families that opt in inside the
/// capability's family list, and RFC 4724 §4.2 lets a helper retain routes
/// only for families listed there. Without the per-family opt-in the peer
/// advertises GR for *no* family and ironbgpd correctly flushes its routes
/// at once, which is not the hold-then-expire scenario these tests exercise.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_with_restart_time(restart_secs: u16) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  [peer-groups.graceful-restart.config]
    enabled      = true
    restart-time = {restart_secs}

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [peer-groups.afi-safis.mp-graceful-restart.config]
      enabled = true

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
    [peer-groups.afi-safis.mp-graceful-restart.config]
      enabled = true

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp config");
    f
}

/// Like [`write_gobgp_config_with_restart_time`] but also sets
/// `notification-enabled = true` in the GracefulRestart config block.
///
/// This causes GoBGP to advertise the RFC 8538 N-bit (0x04) in its
/// `GracefulRestart` capability, enabling notification-mode GR on both sides
/// when ironbgpd is also configured with `graceful_restart_time > 0`.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_with_notification_and_restart_time(restart_secs: u16) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  [peer-groups.graceful-restart.config]
    enabled              = true
    restart-time         = {restart_secs}
    notification-enabled = true

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [peer-groups.afi-safis.mp-graceful-restart.config]
      enabled = true

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
    [peer-groups.afi-safis.mp-graceful-restart.config]
      enabled = true

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp config");
    f
}

/// Writes the gobgpd config for a **route-source** container (AS 65003).
///
/// This is used in two-peer outbound tests: the source announces prefixes to
/// ironbgpd, which then propagates them to the sink (AS 65001).
fn write_gobgp_source_config() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp source config");
    write!(
        f,
        r#"
[global.config]
  as        = 65003
  router-id = "1.0.0.3"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp source config");
    f
}

/// Writes the ironbgpd config file for the test container.
///
/// `peers` is a list of `(address, remote_as)` pairs for every BGP peer
/// ironbgpd should dial.  Every peer gets `import_default = "accept"` and
/// `export_default = "accept"` so that routes flow freely in both directions.
/// Use [`write_daemon_config_no_policy`] or [`write_daemon_config_import_only`]
/// when testing RFC 8212 default-reject semantics.
fn write_daemon_config(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
health_port = {IRONBGPD_HEALTH_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config with `hold_time = 0`, fully disabling
/// ironbgpd's own hold/keepalive timers (`negotiated_hold_time` is
/// `min(local, peer)`, and 0 on either side disables it — see
/// `crates/ironbgp-session/src/fsm/mod.rs`). Used by [`CollisionHarness`]'s
/// `gr-established-override` scenario: the mock peer deliberately abandons a
/// connection without ever closing it, so ironbgpd's own hold timer is
/// the *only* other way it could ever notice something's wrong — disabling
/// it outright makes the RFC 4724 §4.2 incoming-connection-collision code
/// path the only possible way ironbgpd ever leaves `Established` here,
/// rather than merely making a timer race unlikely. Otherwise identical to
/// [`write_daemon_config`].
fn write_daemon_config_no_hold_time(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 0
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config with `metrics_port` set, for
/// [`MetricsHarness`]. Otherwise identical to [`write_daemon_config`].
///
/// `metrics_address` is the wildcard: the endpoint is scraped through a
/// published port, which Docker forwards to the container's own address, not
/// to its loopback, where the default would leave it.
fn write_daemon_config_with_metrics(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as     = 65002
bgp_id       = "10.0.0.2"
hold_time    = 9
grpc_port    = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
metrics_port = {IRONBGPD_METRICS_PORT}
metrics_address = "0.0.0.0"
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config with `[daemon.rpki]` pointed at `rpki_host`
/// (the mock RTR server's container IP), for [`RpkiHarness`]. `reject_invalid`
/// defaults to `true` — exactly the behavior under test. Otherwise identical
/// to [`write_daemon_config`].
fn write_daemon_config_rpki(peers: &[(Ipv4Addr, u32)], rpki_host: Ipv4Addr) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[daemon.rpki]
host = "{rpki_host}"
port = {MOCK_RTR_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config with `role = "provider"` on the single
/// configured peer, for [`RoleHarness`]. The peer (the mock BGP peer
/// container) is thus treated as our Customer — RFC 9234 §5 ingress leak
/// detection applies. Otherwise identical to [`write_daemon_config`].
fn write_daemon_config_role(peer_ip: Ipv4Addr, peer_as: u32) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{peer_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {peer_as}
import_default = "accept"
export_default = "accept"
role           = "provider"
"#
    )
    .expect("write ironbgpd config");
    f
}

/// Writes an ironbgpd config with two peers for [`FaultInjectionHarness`]:
/// a well-behaved GoBGP control peer (proves the daemon stays healthy
/// throughout each scenario) and the adversarial `mock_bgp_fault_peer`
/// (`remote_as` must match its `FAULT_PEER_AS` constant).
fn write_daemon_config_fault_injection(
    control_ip: Ipv4Addr,
    fault_peer_addr: Ipv4Addr,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{control_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65001
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{fault_peer_addr}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65098
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd config");
    f
}

/// Same as [`write_daemon_config_fault_injection`], but ironbgpd has a
/// confederation identifier configured. The fault peer stays plain
/// `External` (unlike
/// [`write_daemon_config_fault_injection_confed_member`]) — used by the
/// confederation-identifier loop-detection scenario, which applies
/// regardless of peer type and is simplest to exercise from an ordinary
/// `External` peer with no confed-segment involvement at all.
fn write_daemon_config_fault_injection_confederation_id(
    control_ip: Ipv4Addr,
    fault_peer_addr: Ipv4Addr,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd confederation-id-only config");
    write!(
        f,
        r#"
[daemon]
local_as         = 65002
bgp_id           = "10.0.0.2"
hold_time        = 9
grpc_port        = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
confederation_id = {CONFEDERATION_ID}

[[peers]]
address        = "{control_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65001
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{fault_peer_addr}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65098
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd confederation-id-only config");
    f
}

/// Same as [`write_daemon_config_fault_injection`], but ironbgpd has a
/// confederation identifier configured and the fault peer is marked
/// `confederation_member = true` — used by RFC 5065 §5 condition 2
/// scenarios, which require ironbgpd to actually classify the fault peer
/// as `PeerType::ConfedMember`, not plain `External`.
fn write_daemon_config_fault_injection_confed_member(
    control_ip: Ipv4Addr,
    fault_peer_addr: Ipv4Addr,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd confed-member config");
    write!(
        f,
        r#"
[daemon]
local_as         = 65002
bgp_id           = "10.0.0.2"
hold_time        = 9
grpc_port        = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
confederation_id = {CONFEDERATION_ID}

[[peers]]
address        = "{control_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65001
import_default = "accept"
export_default = "accept"

[[peers]]
address              = "{fault_peer_addr}"
port                 = {GOBGPD_BGP_PORT}
remote_as            = 65098
confederation_member = true
import_default       = "accept"
export_default       = "accept"
"#
    )
    .expect("write ironbgpd confed-member config");
    f
}

/// Same as [`write_gobgp_config`], but the peer group expects the far-end
/// speaker to present [`CONFEDERATION_ID`] — the confederation's public AS —
/// not `65002`, as its own AS. Required for a control peer paired with
/// [`write_daemon_config_fault_injection_confed_member`]: once ironbgpd
/// has a `confederation_id` configured, it presents that value (not its
/// private Member-AS number) toward any peer it classifies as `External`,
/// per RFC 5065 §4.1(c).
fn write_gobgp_config_confed_control() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp confed-control config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = {CONFEDERATION_ID}
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  [peer-groups.graceful-restart.config]
    enabled      = true
    restart-time = 120

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv6-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp confed-control config");
    f
}

/// Writes an ironbgpd config with `local_ipv6` set for eBGP IPv6 next-hop
/// rewrite.  All other settings are identical to [`write_daemon_config`].
fn write_daemon_config_v6(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as   = 65002
bgp_id     = "10.0.0.2"
local_ipv6 = "2001:db8::2"
hold_time  = 9
grpc_port  = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config whose peer's `address` is itself an IPv6
/// literal — the peer's TCP transport address, not just an NLRI/next-hop
/// value carried over a v4 session (contrast with [`write_daemon_config_v6`]).
/// Used by [`Ipv6TransportHarness`] to prove ironbgpd actually dials a BGP
/// session over IPv6.
fn write_daemon_config_v6_transport(peer: Ipv6Addr, remote_as: u32) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd v6-transport config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{peer}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd v6-transport config");
    f
}

/// Writes an ironbgpd config with **no** import or export policy on any peer.
///
/// For eBGP peers this activates the RFC 8212 defaults: both import and export
/// default to `Reject`.  No routes are accepted into the Loc-RIB and no routes
/// are advertised to peers unless an explicit policy term matches.
fn write_daemon_config_no_policy(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address   = "{ip}"
port      = {GOBGPD_BGP_PORT}
remote_as = {remote_as}
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config with `import_default = "accept"` but **no**
/// `export_default` on any peer.
///
/// Routes are accepted into the Loc-RIB but not re-advertised to any peer:
/// for eBGP peers the RFC 8212 export default is `Reject`.
fn write_daemon_config_import_only(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
"#
        )
        .expect("write ironbgpd peer config");
    }
    f
}

/// Writes an ironbgpd config where each peer accepts IPv4 but rejects IPv6.
///
/// `import_default = "accept"` / `import_default_v6 = "reject"` lets us test
/// that the two per-AFI defaults are independent: IPv4 routes from GoBGP are
/// installed while IPv6 routes are dropped at the import gate.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_ipv4_accept_ipv6_reject(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd config");
    write!(
        f,
        r#"
[daemon]
local_as   = 65002
bgp_id     = "10.0.0.2"
local_ipv6 = "2001:db8::2"
hold_time  = 9
grpc_port  = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address           = "{ip}"
port              = {GOBGPD_BGP_PORT}
remote_as         = {remote_as}
import_default    = "accept"
import_default_v6 = "reject"
export_default    = "accept"
"#
        )
        .expect("write ironbgpd per-peer config");
    }
    f
}

/// Writes an ironbgpd config with `export_default = "reject"` and
/// `local_ipv6` set.
///
/// Regression coverage for the IPv6 export-policy fix (CHANGELOG.md
/// 2026-07-02): `propagate_prefix_v6` previously never consulted any export
/// policy at all, so `export_default = "reject"` correctly blocked IPv4
/// routes but had no effect on IPv6 routes. This config isolates the IPv6
/// export path so a real BGP session can prove the fix.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_v6_export_reject(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd v6-export-reject config");
    write!(
        f,
        r#"
[daemon]
local_as   = 65002
bgp_id     = "10.0.0.2"
local_ipv6 = "2001:db8::2"
hold_time  = 9
grpc_port  = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "reject"
"#
        )
        .expect("write ironbgpd per-peer config");
    }
    f
}

/// Writes a GoBGP config with a **static neighbor** and TCP MD5 authentication.
///
/// Dynamic neighbors cannot be used with TCP MD5SIG: the Linux kernel requires
/// the key to be pre-installed on the listener for a specific peer IP before
/// the SYN arrives.  A static neighbor entry is the only correct approach.
///
/// The `ironbgpd_ip` argument is the IP that ironbgpd will dial from —
/// GoBGP configures `TCP_MD5SIG` on its listener for that address.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_md5(ironbgpd_ip: &str, key: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp md5 config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "{ironbgpd_ip}"
    peer-as          = 65002
    auth-password    = "{key}"
  [neighbors.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [neighbors.transport.config]
    passive-mode = true

  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
"#
    )
    .expect("write gobgp md5 config");
    f
}

/// Writes an ironbgpd config with `graceful_restart_time` set.
///
/// Identical to `write_daemon_config` but adds `graceful_restart_time` to the
/// `[daemon]` stanza so ironbgpd advertises the GracefulRestart capability with
/// forwarding-preserved families.  Used to verify that upstream peers hold our
/// routes during the restart window (RFC 4724 §3 helper role).
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_gr(peers: &[(Ipv4Addr, u32)], restart_time: u16) -> NamedTempFile {
    write_daemon_config_gr_with(peers, restart_time, "")
}

/// [`write_daemon_config_gr`] with `shutdown_mode = "{shutdown_mode}"`.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_gr_shutdown(
    peers: &[(Ipv4Addr, u32)],
    restart_time: u16,
    shutdown_mode: &str,
) -> NamedTempFile {
    write_daemon_config_gr_with(
        peers,
        restart_time,
        &format!("shutdown_mode = \"{shutdown_mode}\"\n"),
    )
}

fn write_daemon_config_gr_with(
    peers: &[(Ipv4Addr, u32)],
    restart_time: u16,
    daemon_lines: &str,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd GR config");
    write!(
        f,
        r#"
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
hold_time             = 9
grpc_port             = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
graceful_restart_time = {restart_time}
{daemon_lines}"#
    )
    .expect("write ironbgpd GR config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd GR peer config");
    }
    f
}

/// Writes an ironbgpd config for [`GrIpv6ObserverHarness`]: two eBGP peers
/// (a GR-capable source and a plain observer) plus `local_ipv6` so IPv6 NLRI
/// can be exchanged with both.
///
/// Regression coverage for the `on_gr_deadline_expired` IPv6 fix
/// (CHANGELOG.md 2026-07-03): the source peer's restart window expiring
/// must produce a real BGP WITHDRAW to the observer peer, not just remove
/// the route from ironbgpd's own Loc-RIB.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_gr_v6_observer(
    source_ip: Ipv4Addr,
    source_as: u32,
    restart_time: u16,
    observer_ip: Ipv4Addr,
    observer_as: u32,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd GR v6 observer config");
    write!(
        f,
        r#"
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
local_ipv6            = "2001:db8::2"
hold_time             = 9
grpc_port             = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
graceful_restart_time = {restart_time}

[[peers]]
address        = "{source_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {source_as}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{observer_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {observer_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd GR v6 observer config");
    f
}

/// Writes an ironbgpd config with `connect_retry_time` set per-peer.
///
/// Identical to `write_daemon_config` except each peer has a
/// `connect_retry_time` override.  Use a short value (e.g. `2`) in tests that
/// kill and restart a peer and need ironbgpd to reconnect quickly rather
/// than waiting the RFC-default 120 s.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_fast_retry(
    peers: &[(Ipv4Addr, u32)],
    connect_retry_secs: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd fast-retry config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd fast-retry config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address             = "{ip}"
port                = {GOBGPD_BGP_PORT}
remote_as           = {remote_as}
import_default      = "accept"
export_default      = "accept"
connect_retry_time  = {connect_retry_secs}
"#
        )
        .expect("write ironbgpd fast-retry peer config");
    }
    f
}

/// Writes an ironbgpd config with `graceful_restart_time` and `restarting = true`.
///
/// Identical to [`write_daemon_config_gr`] but also sets `restarting = true` so
/// ironbgpd sets the RFC 4724 §3 Restart State (R) bit in the initial OPEN.
/// Used to verify that the R-bit is encoded and visible to the peer.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_gr_restarting(
    peers: &[(Ipv4Addr, u32)],
    restart_time: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd GR restarting config");
    write!(
        f,
        r#"
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
hold_time             = 9
grpc_port             = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
graceful_restart_time = {restart_time}
restarting            = true
"#
    )
    .expect("write ironbgpd GR restarting config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd GR restarting peer config");
    }
    f
}

/// Writes an ironbgpd config with TCP MD5 authentication on every peer.
///
/// Identical to `write_daemon_config` but adds `md5_password = "<key>"`
/// to each peer stanza so ironbgpd's outbound socket is keyed before
/// `connect()`.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_md5(peers: &[(Ipv4Addr, u32)], key: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd md5 config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd md5 config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
md5_password   = "{key}"
"#
        )
        .expect("write ironbgpd md5 peer config");
    }
    f
}

// ── Low-level container helpers (CLI-based) ───────────────────────────────────

/// Start a Docker container via the CLI and return its container ID.
///
/// This is the escape hatch for features testcontainers does not expose:
/// `--ip` for fixed IP assignment and `--cap-add` for Linux capabilities.
/// Both are required for TCP MD5SIG tests.
///
/// # Panics
///
/// Panics if `docker run` exits non-zero.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn docker_start(
    name: &str,
    image: &str,
    network: &str,
    ip: Option<&str>,
    cap_net_admin: bool,
    volume_src: &str,
    volume_dst: &str,
    host_grpc_port: Option<u16>,
    cmd: Option<&str>,
) -> ContainerGuard {
    docker_start_with_caps(
        name,
        image,
        network,
        ip,
        cap_net_admin,
        false,
        volume_src,
        volume_dst,
        host_grpc_port,
        cmd,
    )
}

/// Like [`docker_start`] but with an optional `--privileged` flag for
/// containers that require capabilities beyond `CAP_NET_ADMIN` (e.g. FRR's
/// bgpd requires `CAP_SYS_ADMIN` for netlink operations on Linux).
///
/// # Panics
///
/// Panics if `docker run` exits non-zero.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn docker_start_with_caps(
    name: &str,
    image: &str,
    network: &str,
    ip: Option<&str>,
    cap_net_admin: bool,
    privileged: bool,
    volume_src: &str,
    volume_dst: &str,
    host_grpc_port: Option<u16>,
    cmd: Option<&str>,
) -> ContainerGuard {
    let mut args: Vec<String> = vec![
        "run".into(),
        "--detach".into(),
        format!("--name={name}"),
        format!("--network={network}"),
    ];
    if let Some(fixed_ip) = ip {
        args.push(format!("--ip={fixed_ip}"));
    }
    if cap_net_admin {
        args.push("--cap-add=NET_ADMIN".into());
    }
    if privileged {
        args.push("--privileged".into());
    }
    args.push(format!("--volume={volume_src}:{volume_dst}"));
    if let Some(host_port) = host_grpc_port {
        args.push(format!("--publish={host_port}:{IRONBGPD_GRPC_PORT}"));
    }
    args.push(image_reference(image));
    if let Some(c) = cmd {
        args.push(c.into());
    }

    let output = Command::new("docker")
        .args(&args)
        .output()
        .expect("docker run");
    assert!(
        output.status.success(),
        "docker run {image} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = std::str::from_utf8(&output.stdout)
        .expect("docker run output is UTF-8")
        .trim()
        .to_owned();
    ContainerGuard(id)
}

/// Like [`docker_start`] but also publishes ironbgpd's metrics port to the
/// host, for [`MetricsHarness`]. Kept as a separate function rather than
/// widening [`docker_start_with_caps`]'s already-long parameter list.
///
/// # Panics
///
/// Panics if `docker run` exits non-zero.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn docker_start_with_metrics(
    name: &str,
    image: &str,
    network: &str,
    volume_src: &str,
    volume_dst: &str,
    host_grpc_port: u16,
    host_metrics_port: u16,
    cmd: &str,
) -> ContainerGuard {
    let args: Vec<String> = vec![
        "run".into(),
        "--detach".into(),
        format!("--name={name}"),
        format!("--network={network}"),
        format!("--volume={volume_src}:{volume_dst}"),
        format!("--publish={host_grpc_port}:{IRONBGPD_GRPC_PORT}"),
        format!("--publish={host_metrics_port}:{IRONBGPD_METRICS_PORT}"),
        image_reference(image),
        cmd.into(),
    ];

    let output = Command::new("docker")
        .args(&args)
        .output()
        .expect("docker run");
    assert!(
        output.status.success(),
        "docker run {image} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = std::str::from_utf8(&output.stdout)
        .expect("docker run output is UTF-8")
        .trim()
        .to_owned();
    ContainerGuard(id)
}

/// Like [`docker_start_with_caps`] but always grants `CAP_NET_ADMIN` and also
/// publishes ironbgpd's metrics port — for the metrics-enabled
/// [`FibHarness`] variant that needs both real kernel FIB writes (netlink)
/// and a scrapeable `/metrics` endpoint in the same container. Kept as a
/// separate function rather than widening [`docker_start_with_caps`] or
/// [`docker_start_with_metrics`], both of which have several existing call
/// sites that don't need this exact combination.
///
/// # Panics
///
/// Panics if `docker run` exits non-zero.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn docker_start_with_net_admin_and_metrics(
    name: &str,
    image: &str,
    network: &str,
    ip: &str,
    volume_src: &str,
    volume_dst: &str,
    host_grpc_port: u16,
    host_metrics_port: u16,
    cmd: &str,
) -> ContainerGuard {
    let args: Vec<String> = vec![
        "run".into(),
        "--detach".into(),
        format!("--name={name}"),
        format!("--network={network}"),
        format!("--ip={ip}"),
        "--cap-add=NET_ADMIN".into(),
        format!("--volume={volume_src}:{volume_dst}"),
        format!("--publish={host_grpc_port}:{IRONBGPD_GRPC_PORT}"),
        format!("--publish={host_metrics_port}:{IRONBGPD_METRICS_PORT}"),
        image_reference(image),
        cmd.into(),
    ];

    let output = Command::new("docker")
        .args(&args)
        .output()
        .expect("docker run");
    assert!(
        output.status.success(),
        "docker run {image} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = std::str::from_utf8(&output.stdout)
        .expect("docker run output is UTF-8")
        .trim()
        .to_owned();
    ContainerGuard(id)
}

/// Block (synchronously, with short sleeps) until the container's Docker
/// HEALTHCHECK reports `healthy`, or panic if `timeout` expires.
///
/// This is a blocking poll — acceptable in tests where the startup path is
/// already sequential and the wait is at most a few seconds.
///
/// # Panics
///
/// Panics if `docker inspect` fails or `timeout` expires before the container
/// reports `healthy`.
pub fn wait_container_healthy(container_id: &str, timeout: Duration) {
    use std::time::Instant;
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{.State.Health.Status}}",
                container_id,
            ])
            .output()
            .expect("docker inspect");
        let status = std::str::from_utf8(&output.stdout)
            .unwrap_or("")
            .trim()
            .to_owned();
        if status == "healthy" {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "container {container_id} did not become healthy within {timeout:?} (last status: {status:?})"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

// ── Md5Harness ────────────────────────────────────────────────────────────────

/// Fixed container IPs for TCP MD5SIG tests, in the network's subnet
/// ([`SubnetPool::MD5`]): both must be known before either container starts,
/// a prerequisite for configuring `TCP_MD5SIG` on both sides.
#[must_use]
pub fn md5_gobgp_ip(subnet: Subnet) -> String {
    subnet.host_str(10)
}

#[must_use]
pub fn md5_ironbgpd_ip(subnet: Subnet) -> String {
    subnet.host_str(20)
}

/// A test environment for RFC 2385 TCP MD5 authentication tests.
///
/// Uses a Docker subnet with **fixed container IPs** and grants `CAP_NET_ADMIN`
/// to both containers so the Linux kernel accepts the `setsockopt(TCP_MD5SIG)`
/// calls.  GoBGP is configured with a static neighbor (not dynamic) because
/// `TCP_MD5SIG` requires knowing the peer IP before the SYN arrives.
///
/// # Panics
///
/// [`Md5Harness::new`] panics if Docker is not running, either image is
/// missing, or the BGP session does not reach `Established` within 30 seconds.
pub struct Md5Harness {
    // Containers must drop before the network.
    _gobgpd: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// The GoBGP container's IP on the shared network.
    pub gobgp_ip: Ipv4Addr,
    _network: DockerNetwork,
}

impl Md5Harness {
    /// Stand up both containers with the same MD5 key and wait for the session.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new(key: &str) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-md5-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::MD5);
        let gobgp_ip_str = md5_gobgp_ip(network.subnet());
        let ironbgpd_ip_str = md5_ironbgpd_ip(network.subnet());

        // Both IPs are known before either container starts — write configs now.
        let gobgpd_config = write_gobgp_config_md5(&ironbgpd_ip_str, key);
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd_config =
            write_daemon_config_md5(&[(gobgp_ip_str.parse().unwrap(), 65001)], key);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        // Start GoBGP with a fixed IP and CAP_NET_ADMIN (needed for TCP_MD5SIG
        // on the listener socket).
        let gobgpd = docker_start(
            &format!("gobgpd-md5-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            Some(&gobgp_ip_str),
            true,
            &gobgpd_config_path,
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );

        // Wait for GoBGP's HEALTHCHECK before starting ironbgpd — the MD5
        // key must be installed on the listener before ironbgpd's SYN arrives.
        wait_container_healthy(&gobgpd.0, Duration::from_secs(30));

        // Start ironbgpd with a fixed IP and CAP_NET_ADMIN (needed for
        // TCP_MD5SIG on the outbound socket before connect()).
        let ironbgpd = docker_start(
            &format!("ironbgpd-md5-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgpd_ip_str),
            true,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for Md5Harness");

        let gobgp_ip: Ipv4Addr = gobgp_ip_str.parse().unwrap();
        wait_for_established(&mut client, gobgp_ip, Duration::from_secs(30))
            .await
            .expect("MD5-authenticated BGP session did not reach Established within 30 s");

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            gobgp_ip,
            _network: network,
        }
    }
}

// ── Md5InboundHarness ────────────────────────────────────────────────────────

/// Port ironbgpd dials in [`Md5InboundHarness`]: `discard`, on which nothing
/// listens in the GoBGP container, so ironbgpd's own connection attempts
/// never reach a BGP speaker. (With a key installed, the unsigned reset from a
/// port with no listener is dropped, so the attempt times out instead of being
/// refused, RFC 2385 §4.1; either way it never connects.)
pub const MD5_INBOUND_DEAD_PORT: u16 = 9;

/// Writes a GoBGP config that actively dials ironbgpd, signing with `key`
/// when given (`auth-password`), and retries every 2 seconds.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_md5_dialer(ironbgpd_ip: &str, key: Option<&str>) -> NamedTempFile {
    let auth = key.map_or_else(String::new, |k| format!("auth-password    = \"{k}\""));
    let mut f = NamedTempFile::new().expect("create temp gobgp md5 dialer config");
    write!(
        f,
        r#"
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "{ironbgpd_ip}"
    peer-as          = 65002
    {auth}
  [neighbors.timers.config]
    hold-time          = 9
    keepalive-interval = 3
    connect-retry      = 2
  [neighbors.transport.config]
    passive-mode = false

  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
"#
    )
    .expect("write gobgp md5 dialer config");
    f
}

/// Writes an ironbgpd config with one MD5 peer that ironbgpd dials on
/// [`MD5_INBOUND_DEAD_PORT`], so a session can only come up through
/// ironbgpd's listener.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_md5_inbound_only(peer: Ipv4Addr, key: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd md5 inbound config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address            = "{peer}"
port               = {MD5_INBOUND_DEAD_PORT}
remote_as          = 65001
import_default     = "accept"
export_default     = "accept"
md5_password       = "{key}"
"#
    )
    .expect("write ironbgpd md5 inbound config");
    f
}

/// A TCP MD5 test environment in which only GoBGP initiates: GoBGP dials
/// ironbgpd's BGP listener (signing with `gobgp_key`, if any), and
/// ironbgpd, configured with `ironbgpd_key`, dials a port where nothing
/// listens. A session that reaches `Established` was therefore accepted by
/// ironbgpd's listener (issue #66).
///
/// Unlike [`Md5Harness::new`], this does not wait for the session; the test
/// decides what to expect.
pub struct Md5InboundHarness {
    // Containers must drop before the network.
    _gobgpd: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// The GoBGP container's IP on the shared network.
    pub gobgp_ip: Ipv4Addr,
    _network: DockerNetwork,
}

impl Md5InboundHarness {
    /// Starts ironbgpd, then a GoBGP that dials it.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, an image is missing, or a container
    /// does not become healthy.
    #[must_use]
    pub fn new(ironbgpd_key: &str, gobgp_key: Option<&str>) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-md5-inbound-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::MD5);
        let gobgp_ip_str = md5_gobgp_ip(network.subnet());
        let ironbgpd_ip_str = md5_ironbgpd_ip(network.subnet());
        let gobgp_ip: Ipv4Addr = gobgp_ip_str.parse().unwrap();

        let ironbgpd_config = write_daemon_config_md5_inbound_only(gobgp_ip, ironbgpd_key);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();
        let gobgpd_config = write_gobgp_config_md5_dialer(&ironbgpd_ip_str, gobgp_key);
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start(
            &format!("ironbgpd-md5-inbound-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgpd_ip_str),
            true,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );
        let client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for Md5InboundHarness");

        let gobgpd = docker_start(
            &format!("gobgpd-md5-inbound-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            Some(&gobgp_ip_str),
            true,
            &gobgpd_config_path,
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );
        wait_container_healthy(&gobgpd.0, Duration::from_secs(30));

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            gobgp_ip,
            _network: network,
        }
    }
}

// ── FibHarness ───────────────────────────────────────────────────────────────

/// Fixed container IPs for FIB integration tests, in the network's subnet
/// ([`SubnetPool::FIB`]).
#[must_use]
pub fn fib_ironbgpd_ip(subnet: Subnet) -> String {
    subnet.host_str(2)
}

#[must_use]
pub fn fib_gobgp_ip(subnet: Subnet) -> String {
    subnet.host_str(3)
}

/// Test harness for FIB integration tests.
///
/// Starts ironbgpd with `CAP_NET_ADMIN` so `FibWriter` can issue
/// `RTM_NEWROUTE` / `RTM_DELROUTE` via netlink. Uses fixed container IPs on a
/// dedicated subnet so the GoBGP peer address is known before either container
/// starts (required for fixed-IP routing).
///
/// # Panics
///
/// [`FibHarness::new`] panics if Docker is not running, either image is
/// missing, or the BGP session does not reach `Established` within 30 seconds.
pub struct FibHarness {
    _gobgpd: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// GoBGP container ID — used for `gobgp_announce` / `gobgp_withdraw`.
    pub gobgpd_id: String,
    /// ironbgpd container ID — used for `ip route` inspection.
    pub ironbgpd_id: String,
    pub gobgp_ip: Ipv4Addr,
    /// Host-mapped port for ironbgpd's `/metrics` endpoint. Only `Some`
    /// when constructed via [`FibHarness::new_with_metrics`].
    pub metrics_host_port: Option<u16>,
    _network: DockerNetwork,
}

impl FibHarness {
    /// Stand up GoBGP + ironbgpd with `CAP_NET_ADMIN` and wait for the
    /// BGP session to reach `Established`.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or the BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new() -> Self {
        Self::start(None, false, "").await
    }

    /// Like [`FibHarness::new`], with `settings` as extra lines of the
    /// daemon's `[daemon]` table.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or the BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new_with_daemon_settings(settings: &str) -> Self {
        Self::start(None, false, settings).await
    }

    /// Like [`FibHarness::new`] but the GoBGP session has agreed to honor the
    /// RFC 7999 BLACKHOLE community for `authorized_prefixes`
    /// (`blackhole_authorized_prefixes` in the peer's config). Without that
    /// agreement — the default of every other harness — ironbgpd ignores
    /// BLACKHOLE announcements.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or the BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new_with_blackhole(authorized_prefixes: &[&str]) -> Self {
        Self::start(Some(authorized_prefixes), false, "").await
    }

    /// [`FibHarness::new_with_blackhole`] plus the metrics port of
    /// [`FibHarness::new_with_metrics`].
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or the BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new_with_metrics_and_blackhole(authorized_prefixes: &[&str]) -> Self {
        Self::start(Some(authorized_prefixes), true, "").await
    }

    async fn start(blackhole: Option<&[&str]>, metrics: bool, settings: &str) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let metrics_host_port = metrics.then(alloc_metrics_port);
        let tag = if metrics { "fib-metrics" } else { "fib" };
        let network_name = format!("ironbgp-{tag}-test-{test_id}");

        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::FIB);
        let gobgp_ip_str = fib_gobgp_ip(network.subnet());
        let ironbgpd_ip_str = fib_ironbgpd_ip(network.subnet());

        let gobgp_ip: Ipv4Addr = gobgp_ip_str.parse().unwrap();

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let mut ironbgpd_config = if metrics {
            write_daemon_config_with_metrics(&[(gobgp_ip, 65001)])
        } else {
            write_daemon_config(&[(gobgp_ip, 65001)])
        };
        if let Some(prefixes) = blackhole {
            // The writers above end inside the one `[[peers]]` table, so a
            // trailing key belongs to it.
            let list = prefixes
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(ironbgpd_config, "blackhole_authorized_prefixes = [{list}]")
                .expect("write blackhole_authorized_prefixes");
        }
        if !settings.is_empty() {
            let path = ironbgpd_config.path();
            let written = std::fs::read_to_string(path).expect("read ironbgpd config");
            assert!(
                written.contains("[daemon]\n"),
                "no [daemon] table:\n{written}"
            );
            let with = written.replacen("[daemon]\n", &format!("[daemon]\n{settings}\n"), 1);
            std::fs::write(path, with).expect("write daemon settings");
        }
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let gobgpd = docker_start(
            &format!("gobgpd-{tag}-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            Some(&gobgp_ip_str),
            false,
            &gobgpd_config_path,
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );

        wait_container_healthy(&gobgpd.0, Duration::from_secs(30));

        // CAP_NET_ADMIN is required for FibWriter to issue RTM_NEWROUTE via netlink.
        let ironbgpd = if let Some(metrics_host_port) = metrics_host_port {
            docker_start_with_net_admin_and_metrics(
                &format!("ironbgpd-{tag}-{test_id}"),
                IRONBGPD_IMAGE,
                &network_name,
                &ironbgpd_ip_str,
                &ironbgpd_config_path,
                "/etc/ironbgpd.toml",
                grpc_host_port,
                metrics_host_port,
                "/etc/ironbgpd.toml",
            )
        } else {
            docker_start(
                &format!("ironbgpd-{tag}-{test_id}"),
                IRONBGPD_IMAGE,
                &network_name,
                Some(&ironbgpd_ip_str),
                true,
                &ironbgpd_config_path,
                "/etc/ironbgpd.toml",
                Some(grpc_host_port),
                Some("/etc/ironbgpd.toml"),
            )
        };

        let gobgpd_id = gobgpd.0.clone();
        let ironbgpd_id = ironbgpd.0.clone();

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for FibHarness");

        wait_for_established(&mut client, gobgp_ip, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            gobgpd_id,
            ironbgpd_id,
            gobgp_ip,
            metrics_host_port,
            _network: network,
        }
    }

    /// Like [`FibHarness::new`] but also publishes ironbgpd's metrics
    /// port, for tests that need to correlate a real kernel FIB write with
    /// the Prometheus-visible `ironbgpd_bgp_fib_*`/
    /// `ironbgpd_bgp_import_policy_rejected_total` metrics in the same
    /// session — `MetricsHarness` has no `CAP_NET_ADMIN`, so it can't observe
    /// real kernel FIB state, and the plain `FibHarness::new` has no
    /// `/metrics` endpoint at all.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or the BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new_with_metrics() -> Self {
        Self::start(None, true, "").await
    }

    /// Announce a prefix from GoBGP into ironbgpd's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp announce");
        assert!(status.success(), "gobgp announce {prefix} failed: {status}");
    }

    /// Withdraw a prefix from GoBGP's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_withdraw(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args(["gobgp", "global", "rib", "del", prefix])
            .status()
            .expect("docker exec gobgp withdraw");
        assert!(status.success(), "gobgp withdraw {prefix} failed: {status}");
    }

    /// Withdraw an IPv6 prefix from GoBGP's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_withdraw_v6(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args(["gobgp", "global", "rib", "-a", "ipv6", "del", prefix])
            .status()
            .expect("docker exec gobgp withdraw v6");
        assert!(
            status.success(),
            "gobgp withdraw v6 {prefix} failed: {status}"
        );
    }

    /// Announce an IPv6 prefix tagged with the BLACKHOLE community (65535:666,
    /// RFC 7999) from GoBGP, so ironbgpd receives it in an MP_REACH_NLRI.
    /// The next hop is the unspecified-free documentation address
    /// `2001:db8::1` (a blackhole's next hop is never used).
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_announce_blackhole_v6(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp",
                "global",
                "rib",
                "-a",
                "ipv6",
                "add",
                prefix,
                "nexthop",
                "2001:db8::1",
                "origin",
                "igp",
                "community",
                "65535:666",
            ])
            .status()
            .expect("docker exec gobgp announce blackhole v6");
        assert!(
            status.success(),
            "gobgp announce blackhole v6 {prefix} failed: {status}"
        );
    }

    /// Announce a prefix tagged with the BLACKHOLE community (65535:666,
    /// RFC 7999) from GoBGP so ironbgpd receives a BLACKHOLE UPDATE.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_announce_blackhole(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp",
                "global",
                "rib",
                "add",
                prefix,
                "nexthop",
                &self.gobgp_ip.to_string(),
                "origin",
                "igp",
                "community",
                "65535:666",
            ])
            .status()
            .expect("docker exec gobgp announce blackhole");
        assert!(
            status.success(),
            "gobgp announce blackhole {prefix} failed: {status}"
        );
    }
}

// ── MetricsHarness ───────────────────────────────────────────────────────────

/// Test harness for the Prometheus `/metrics` endpoint (`crates/ironbgpd/src/metrics.rs`).
///
/// Starts ironbgpd with `metrics_port` configured and publishes both the
/// gRPC and metrics ports to the host, so tests can assert on the *actual*
/// rendered Prometheus output — not just on the internal `metrics` crate
/// calls (which are covered separately by unit tests in
/// `crates/ironbgpd/src/metrics.rs`). This is what proves the event-loop hooks in
/// `daemon/mod.rs` (`on_session_established`, `on_route_update`, etc.) are
/// correctly wired, not just correct in isolation.
///
/// # Panics
///
/// [`MetricsHarness::new`] panics if Docker is not running, either image is
/// missing, or the BGP session does not reach `Established` within 30 seconds.
pub struct MetricsHarness {
    _gobgpd: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// GoBGP container ID — used by `gobgp_announce`.
    pub gobgpd_id: String,
    /// IP address that gobgpd appears as to ironbgpd on the shared network.
    pub gobgp_ip: Ipv4Addr,
    /// Host-mapped port for ironbgpd's `/metrics` endpoint.
    pub metrics_host_port: u16,
    _network: DockerNetwork,
}

impl MetricsHarness {
    /// Stand up GoBGP + ironbgpd (metrics enabled) and wait for the BGP
    /// session to reach `Established`.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let metrics_host_port = alloc_metrics_port();
        let network_name = format!("ironbgp-metrics-test-{test_id}");

        let network = DockerNetwork::create(network_name.clone());

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let gobgpd = docker_start(
            &format!("gobgpd-metrics-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            None,
            false,
            &gobgpd_config_path,
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );

        wait_container_healthy(&gobgpd.0, Duration::from_secs(30));

        let gobgpd_id = gobgpd.0.clone();
        let gobgp_ip = container_network_ip(&gobgpd_id, &network_name);

        let ironbgpd_config = write_daemon_config_with_metrics(&[(gobgp_ip, 65001)]);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start_with_metrics(
            &format!("ironbgpd-metrics-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            grpc_host_port,
            metrics_host_port,
            "/etc/ironbgpd.toml",
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for MetricsHarness");

        wait_for_established(&mut client, gobgp_ip, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            gobgpd_id,
            gobgp_ip,
            metrics_host_port,
            _network: network,
        }
    }

    /// Announce a prefix from GoBGP into ironbgpd's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp announce");
        assert!(status.success(), "gobgp announce {prefix} failed: {status}");
    }
}

/// Stands up GoBGP + a mock RTR server + ironbgpd (`[daemon.rpki]`
/// configured, default `reject_invalid = true`) and waits for both the BGP
/// session and the RTR sync to complete.
///
/// The mock RTR server ([`MOCK_RTR_IMAGE`], built from
/// `Dockerfile.mock-rtr`) serves a fixed, deterministic pair of ROAs over
/// the real RFC 8210 wire protocol — see `src/bin/mock_rtr_server.rs` for
/// the exact scenario. This proves ironbgpd actually rejects an Invalid
/// route delivered over a real BGP session, not just that `ironbgp rpki
/// validate` reports `INVALID` in isolation (which the mock-server-free
/// unit tests in `ironbgpd`/`ironbgp-policy` already cover).
///
/// A dedicated struct rather than another `Harness` constructor: `Harness`'s
/// shared constructors all funnel through `new_inner_with_gobgp_config`,
/// whose `make_cfg` closure signature has no way to carry the mock RTR
/// server's discovered IP — mirrors [`MetricsHarness`]'s existing precedent
/// of a separate struct for a scenario with a different container topology.
pub struct RpkiHarness {
    _gobgpd: ContainerAsync<GenericImage>,
    _mock_rtr: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    pub gobgpd_id: String,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    pub peer: Ipv4Addr,
    _network: DockerNetwork,
}

impl RpkiHarness {
    /// # Panics
    ///
    /// Panics if any container fails to start, the BGP session doesn't
    /// reach `Established` within 30s, or the RTR sync doesn't complete
    /// within 15s.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-rpki-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let gobgpd = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-rpki-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd container");
        let gobgpd_id = gobgpd.id().to_owned();
        let gobgpd_addr = container_network_ip(&gobgpd_id, &network_name);

        let mock_rtr = GenericImage::new(MOCK_RTR_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("mock-rtr-{test_id}"))
            .start()
            .await
            .expect("start mock RTR server container");
        let mock_rtr_id = mock_rtr.id().to_owned();
        let mock_rtr_addr = container_network_ip(&mock_rtr_id, &network_name);

        let ironbgpd_config = write_daemon_config_rpki(&[(gobgpd_addr, 65001)], mock_rtr_addr);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-rpki-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for RpkiHarness");

        wait_for_established(&mut client, gobgpd_addr, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");
        wait_for_rpki_synced(&mut client, Duration::from_secs(15))
            .await
            .expect("RTR sync with the mock server did not complete within 15 s");

        Self {
            _gobgpd: gobgpd,
            _mock_rtr: mock_rtr,
            _ironbgpd: ironbgpd,
            gobgpd_id,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            peer: gobgpd_addr,
            _network: network,
        }
    }

    /// Announce a prefix from GoBGP into ironbgpd's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec gobgp` fails or returns a non-zero exit status.
    pub fn gobgp_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp announce");
        assert!(status.success(), "gobgp announce {prefix} failed: {status}");
    }
}

/// Harness for the RFC 9234 (BGP Role + `ONLY_TO_CUSTOMER`) route-leak
/// prevention e2e test — two containers, no `gobgpd`: ironbgpd and a
/// custom mock BGP peer (see `src/bin/mock_bgp_peer.rs`) that speaks real
/// BGP and deliberately sends one leaked route and one clean route.
pub struct RoleHarness {
    _mock_peer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    pub peer: Ipv4Addr,
    _network: DockerNetwork,
}

impl RoleHarness {
    /// # Panics
    ///
    /// Panics if either container fails to start, or the BGP session doesn't
    /// reach `Established` within 30s.
    pub async fn new() -> Self {
        const MOCK_PEER_AS: u32 = 65099;

        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-role-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        let mock_peer = GenericImage::new(MOCK_BGP_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-peer-{test_id}"))
            .start()
            .await
            .expect("start mock BGP peer container");
        let mock_peer_id = mock_peer.id().to_owned();
        let mock_peer_addr = container_network_ip(&mock_peer_id, &network_name);

        let ironbgpd_config = write_daemon_config_role(mock_peer_addr, MOCK_PEER_AS);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-role-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for RoleHarness");

        wait_for_established(&mut client, mock_peer_addr, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        Self {
            _mock_peer: mock_peer,
            _ironbgpd: ironbgpd,
            _ironbgpd_config: ironbgpd_config,
            client,
            peer: mock_peer_addr,
            _network: network,
        }
    }
}

/// Harness for the adversarial-input / fault-injection e2e tests (TODO.md
/// Tier 3 #11) — three containers: a well-behaved GoBGP **control** peer
/// (proves ironbgpd stays healthy throughout each scenario) and the
/// adversarial [`MOCK_BGP_FAULT_PEER_IMAGE`] (see
/// `src/bin/mock_bgp_fault_peer.rs`), plus ironbgpd itself.
pub struct FaultInjectionHarness {
    _control_peer: ContainerAsync<GenericImage>,
    _fault_peer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    pub control_peer: Ipv4Addr,
    pub fault_peer: Ipv4Addr,
    pub fault_peer_container_id: String,
    _network: DockerNetwork,
}

impl FaultInjectionHarness {
    /// Starts ironbgpd, a GoBGP control peer, and the adversarial mock
    /// peer running `scenario` (see `mock_bgp_fault_peer.rs`'s module doc for
    /// the full scenario list), then waits for the control peer's session to
    /// reach `Established`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or the control peer's session
    /// doesn't reach `Established` within 30s.
    pub async fn new(scenario: &str) -> Self {
        Self::new_inner(
            scenario,
            write_daemon_config_fault_injection,
            write_gobgp_config,
        )
        .await
    }

    /// Same as [`Self::new`], but ironbgpd is configured with a
    /// confederation identifier and the fault peer is marked
    /// `confederation_member = true` — i.e. classified as `PeerType::ConfedMember`
    /// rather than plain `External`. Used by RFC 5065 §5 condition 2
    /// scenarios (`rfc5065-confed-member-*`), which are only malformed when
    /// sent by a peer ironbgpd actually believes is a fellow Member-AS.
    ///
    /// Also swaps in a control-peer GoBGP config that expects ironbgpd to
    /// present the confederation identifier as its own AS (RFC 5065 §4.1(c):
    /// a genuine external peer sees the confederation identifier, not
    /// ironbgpd's private Member-AS number) — [`write_gobgp_config`]'s
    /// plain `peer-as = 65002` would otherwise reject ironbgpd's OPEN
    /// with a Bad Peer AS NOTIFICATION.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or the control peer's session
    /// doesn't reach `Established` within 30s.
    pub async fn new_confed_member(scenario: &str) -> Self {
        Self::new_inner(
            scenario,
            write_daemon_config_fault_injection_confed_member,
            write_gobgp_config_confed_control,
        )
        .await
    }

    /// Same as [`Self::new`], but ironbgpd is configured with a
    /// confederation identifier while the fault peer stays plain
    /// `External`. Used by the confederation-identifier loop-detection
    /// scenario (`confederation-id-loop`), which applies to AS_PATH content
    /// regardless of the sending peer's classification.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or the control peer's session
    /// doesn't reach `Established` within 30s.
    pub async fn new_with_confederation_id(scenario: &str) -> Self {
        Self::new_inner(
            scenario,
            write_daemon_config_fault_injection_confederation_id,
            write_gobgp_config_confed_control,
        )
        .await
    }

    async fn new_inner(
        scenario: &str,
        make_cfg: fn(Ipv4Addr, Ipv4Addr) -> NamedTempFile,
        make_gobgp_cfg: fn() -> NamedTempFile,
    ) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-fault-injection-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        let gobgpd_config = make_gobgp_cfg();
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let control_peer = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-fault-injection-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start GoBGP control peer container");
        let control_peer_id = control_peer.id().to_owned();
        let control_peer_addr = container_network_ip(&control_peer_id, &network_name);

        let fault_peer = GenericImage::new(MOCK_BGP_FAULT_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd([scenario])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-fault-peer-{test_id}"))
            .start()
            .await
            .expect("start mock BGP fault peer container");
        let fault_peer_id = fault_peer.id().to_owned();
        let fault_peer_addr = container_network_ip(&fault_peer_id, &network_name);

        let ironbgpd_config = make_cfg(control_peer_addr, fault_peer_addr);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-fault-injection-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for FaultInjectionHarness");

        wait_for_established(&mut client, control_peer_addr, Duration::from_secs(30))
            .await
            .expect("control peer session did not reach Established within 30 s");

        Self {
            _control_peer: control_peer,
            _fault_peer: fault_peer,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            control_peer: control_peer_addr,
            fault_peer: fault_peer_addr,
            fault_peer_container_id: fault_peer_id,
            _network: network,
        }
    }
}

/// Harness for [`MOCK_BGP_COLLISION_PEER_IMAGE`] scenarios — proves RFC 4271
/// §6.8 (connection collision resolution) and RFC 4724 §4.2 (Established-
/// state Graceful-Restart override) against a real, deliberately-sequenced
/// second TCP connection, not just an in-process mock transport.
///
/// The mock both listens (for ironbgpd's outbound dial, connection #1)
/// and dials back into ironbgpd's own listener (connection #2) — so
/// unlike every other harness in this file, the mock container must start
/// *before* ironbgpd (its listener needs to already be up when
/// ironbgpd dials it), and must be told ironbgpd's container name (not
/// IP — Docker's embedded DNS on this bridge network resolves it, and by the
/// time the mock dials back ironbgpd is already up and network-attached,
/// so no pre-assigned static IP is needed).
pub struct CollisionHarness {
    _mock_peer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    pub mock_peer: Ipv4Addr,
    _network: DockerNetwork,
}

impl CollisionHarness {
    /// Starts the collision mock peer (running `scenario` — see
    /// `mock_bgp_collision_peer.rs`'s module doc for the full scenario list)
    /// and ironbgpd, then waits for ironbgpd's session to reach
    /// `Established`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or the session doesn't reach
    /// `Established` within 30s.
    pub async fn new(scenario: &str) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-collision-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // Both names are needed before either container starts: the mock's
        // argv names ironbgpd (to dial back into), and ironbgpd's
        // config names the mock's IP (read back after the mock starts).
        let mock_name = format!("mock-bgp-collision-{test_id}");
        let ironbgpd_name = format!("ironbgpd-collision-{test_id}");

        let mock_peer = GenericImage::new(MOCK_BGP_COLLISION_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd([
                format!("{ironbgpd_name}:{GOBGPD_BGP_PORT}"),
                scenario.to_string(),
            ])
            .with_network(&network_name)
            .with_container_name(mock_name.clone())
            .start()
            .await
            .expect("start mock BGP collision peer container");
        let mock_peer_id = mock_peer.id().to_owned();
        let mock_peer_addr = container_network_ip(&mock_peer_id, &network_name);

        let ironbgpd_config = write_daemon_config_no_hold_time(&[(mock_peer_addr, 65099)]);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(ironbgpd_name)
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for CollisionHarness");

        wait_for_established(&mut client, mock_peer_addr, Duration::from_secs(30))
            .await
            .expect("session did not reach Established within 30 s");

        Self {
            _mock_peer: mock_peer,
            _ironbgpd: ironbgpd,
            _ironbgpd_config: ironbgpd_config,
            client,
            mock_peer: mock_peer_addr,
            _network: network,
        }
    }
}

/// Polls until ironbgpd reports its RTR session as connected and synced
/// (`roa_count > 0`).
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the RTR sync completes.
pub async fn wait_for_rpki_synced(
    client: &mut IronbgpClient,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if tokio::time::Instant::now() > deadline {
            return Err("timed out waiting for RTR sync with the mock server".to_string());
        }
        if let Ok(status) = client.get_rpki_status().await
            && status.connected
            && status.roa_count > 0
        {
            return Ok(());
        }
    }
}

/// Fetches the Prometheus text-format response body from
/// `http://127.0.0.1:<port>/metrics`.
///
/// Uses a raw `std::net::TcpStream` HTTP/1.1 request rather than pulling in an
/// HTTP client crate — this is a single plaintext localhost GET in a test, not
/// production code.
///
/// # Panics
///
/// Panics if the connection fails or the response cannot be read as UTF-8.
#[must_use]
pub fn scrape_metrics_text(port: u16) -> String {
    use std::io::{Read, Write as _};

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))
        .unwrap_or_else(|e| panic!("connect to metrics endpoint on port {port}: {e}"));
    stream
        .write_all(
            format!("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write metrics HTTP request");

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read metrics HTTP response");

    // Strip the HTTP headers — the caller only wants the Prometheus text body.
    response
        .split_once("\r\n\r\n")
        .map_or(response.as_str(), |(_headers, body)| body)
        .to_owned()
}

/// Polls [`scrape_metrics_text`] until `needle` appears in the response body,
/// or panics if `timeout` expires.
///
/// # Panics
///
/// Panics if `needle` does not appear within `timeout`.
pub async fn wait_for_metric(port: u16, needle: &str, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let body = scrape_metrics_text(port);
        if body.contains(needle) {
            return;
        }
        assert!(
            tokio::time::Instant::now() <= deadline,
            "timed out after {timeout:?} waiting for metric containing {needle:?}\n\
             full /metrics response:\n{body}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Polls `docker logs <container_id>` until a line containing `needle`
/// appears.
///
/// Used to observe an outcome recorded by a mock peer running in its own
/// container/process, which a test in this crate cannot otherwise observe
/// directly — e.g. confirming the mock actually received a specific
/// NOTIFICATION, not just that ironbgpd's session state changed. A test
/// that only checks session state and not what the mock actually saw over
/// the wire can pass even when the mock's own connection handling breaks
/// for a reason unrelated to the behavior under test.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before `needle` appears in the
/// container's logs; the error includes the full log tail for diagnosis.
pub async fn wait_for_docker_log(
    container_id: &str,
    needle: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let logs = Command::new("docker")
            .args(["logs", container_id])
            .output()
            .map_or_else(
                |e| format!("<docker logs failed: {e}>"),
                |o| {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    format!("{stdout}{stderr}")
                },
            );
        if logs.contains(needle) {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out after {timeout:?} waiting for {needle:?} in container \
                 {container_id}'s logs\n--- docker logs {container_id} ---\n{logs}"
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Polls `ip route show table 254 proto bgp` inside `container_id` until
/// `prefix` appears as a `blackhole` route.
///
/// The Linux kernel renders RTN_BLACKHOLE routes as:
/// `blackhole <prefix> proto bgp`
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the blackhole route appears.
pub async fn wait_for_kernel_blackhole_route(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            let full_table = Command::new("docker")
                .args(["exec", container_id, "ip", "route", "show", "table", "254"])
                .output()
                .map_or_else(
                    |e| format!("<ip route failed: {e}>"),
                    |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
                );
            return Err(format!(
                "timed out waiting for kernel blackhole route {prefix} (proto bgp) in container {container_id}\nfull table:\n{full_table}"
            ));
        }
        let out = Command::new("docker")
            .args([
                "exec",
                container_id,
                "ip",
                "route",
                "show",
                "table",
                "254",
                "proto",
                "bgp",
            ])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            // The kernel renders RTN_BLACKHOLE as "blackhole <prefix> proto bgp"
            if text.contains("blackhole") && text.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// `ip route show table 254 proto bgp` (or `ip -6 route …`) inside
/// `container_id`, as text — the kernel's view of the BGP-installed routes.
fn kernel_bgp_routes(container_id: &str, ipv6: bool) -> String {
    let mut args = vec!["exec", container_id, "ip"];
    if ipv6 {
        args.push("-6");
    }
    args.extend(["route", "show", "table", "254", "proto", "bgp"]);
    Command::new("docker").args(args).output().map_or_else(
        |e| format!("<ip route failed: {e}>"),
        |o| String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

/// How `ip route` renders `prefix`: host routes (`/32`, `/128`) are printed
/// without the length.
fn kernel_route_needle(prefix: &str) -> &str {
    prefix
        .strip_suffix("/32")
        .or_else(|| prefix.strip_suffix("/128"))
        .unwrap_or(prefix)
}

/// Waits until the kernel shows `prefix` (IPv4, or IPv6 when `ipv6`) as an
/// `RTN_BLACKHOLE` route installed by BGP. `ip` renders it
/// `blackhole <prefix> … proto bgp`; host routes lose their `/32` / `/128`.
///
/// # Errors
///
/// Returns the kernel table when `timeout` expires first.
pub async fn wait_for_kernel_blackhole_route_family(
    container_id: &str,
    prefix: &str,
    ipv6: bool,
    timeout: Duration,
) -> Result<(), String> {
    let needle = kernel_route_needle(prefix);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let text = kernel_bgp_routes(container_id, ipv6);
        if text
            .lines()
            .any(|l| l.starts_with("blackhole") && l.contains(needle))
        {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for kernel blackhole route {prefix} in {container_id}\n\
                 bgp routes:\n{text}"
            ));
        }
    }
}

/// Waits until the kernel no longer shows any BGP-installed route for `prefix`.
///
/// # Errors
///
/// Returns the kernel table when `timeout` expires first.
pub async fn wait_for_kernel_route_absent_family(
    container_id: &str,
    prefix: &str,
    ipv6: bool,
    timeout: Duration,
) -> Result<(), String> {
    let needle = kernel_route_needle(prefix);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let text = kernel_bgp_routes(container_id, ipv6);
        if !text.lines().any(|l| l.contains(needle)) {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for kernel route {prefix} to disappear in {container_id}\n\
                 bgp routes:\n{text}"
            ));
        }
    }
}

/// Asserts that, for `settle` after the call, the kernel never shows a
/// BGP-installed route for `prefix` — the negative counterpart of
/// [`wait_for_kernel_blackhole_route_family`]. Callers order the check after an
/// UPDATE they know was processed (e.g. a later, ordinary route appearing in
/// the kernel) so "absent" cannot just mean "not yet".
///
/// # Panics
///
/// Panics, quoting the kernel table, if a route for `prefix` appears.
pub async fn assert_no_kernel_route_family(
    container_id: &str,
    prefix: &str,
    ipv6: bool,
    settle: Duration,
) {
    let needle = kernel_route_needle(prefix);
    let deadline = tokio::time::Instant::now() + settle;
    loop {
        let text = kernel_bgp_routes(container_id, ipv6);
        assert!(
            !text.lines().any(|l| l.contains(needle)),
            "kernel route for {prefix} appeared in {container_id}:\n{text}"
        );
        if tokio::time::Instant::now() > deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Polls `ip route show table 254 proto bgp` inside `container_id` until
/// `prefix` is absent.
///
/// Shared with both unicast and blackhole withdrawal assertions.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix disappears.
pub async fn wait_for_kernel_blackhole_route_withdrawn(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    wait_for_kernel_route_withdrawn(container_id, prefix, timeout).await
}

/// Polls `ip route show table 254 proto bgp` inside `container_id` until
/// `prefix` appears.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix appears.
pub async fn wait_for_kernel_route(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for kernel route {prefix} (proto bgp) in container {container_id}"
            ));
        }
        let out = Command::new("docker")
            .args([
                "exec",
                container_id,
                "ip",
                "route",
                "show",
                "table",
                "254",
                "proto",
                "bgp",
            ])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// Polls `ip route show table 254 proto bgp` inside `container_id` until
/// `prefix` is absent.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix disappears.
pub async fn wait_for_kernel_route_withdrawn(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            let full_table = Command::new("docker")
                .args(["exec", container_id, "ip", "route", "show", "table", "254"])
                .output()
                .map_or_else(
                    |e| format!("<ip route failed: {e}>"),
                    |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
                );

            let daemon_logs = Command::new("docker")
                .args(["logs", "--tail", "60", container_id])
                .output()
                .map_or_else(
                    |e| format!("<docker logs failed: {e}>"),
                    |o| {
                        let stdout = String::from_utf8_lossy(&o.stdout);
                        let stderr = String::from_utf8_lossy(&o.stderr);
                        format!("stdout:\n{stdout}\nstderr:\n{stderr}")
                    },
                );

            return Err(format!(
                "timed out waiting for kernel route {prefix} to be withdrawn in container {container_id}\n\
                 \n--- ip route show table 254 ---\n{full_table}\n\
                 \n--- daemon logs (last 60 lines) ---\n{daemon_logs}"
            ));
        }
        let out = Command::new("docker")
            .args([
                "exec",
                container_id,
                "ip",
                "route",
                "show",
                "table",
                "254",
                "proto",
                "bgp",
            ])
            .output();
        match out {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                if !text.contains(prefix) {
                    return Ok(());
                }
            }
            Err(_) => return Ok(()),
        }
    }
}

// ── Commands in containers ────────────────────────────────────────────────────

/// Runs `args` in `container_id` and returns what it printed.
///
/// # Panics
///
/// Panics if the command cannot be run or does not succeed, so that a failed
/// query is never mistaken for an empty answer.
#[must_use]
pub fn docker_output(container_id: &str, args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(["exec", container_id])
        .args(args)
        .output()
        .expect("docker exec");
    assert!(
        out.status.success(),
        "{args:?} failed in {container_id}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// ── Polling helpers ───────────────────────────────────────────────────────────

/// Polls until the BGP session with `peer` reaches `Established`.
///
/// Accepts either address family — `Ipv4Addr`/`Ipv6Addr`/`IpAddr` all
/// implement `Into<IpAddr>` — so this one function serves both IPv4-
/// transport tests and IPv6-transport tests without a separate helper.
///
/// Callers that treat a timeout as a test failure should call `.expect("…")`
/// on the return value.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the session reaches
/// `Established`.
pub async fn wait_for_established(
    client: &mut IronbgpClient,
    peer: impl Into<IpAddr>,
    timeout: Duration,
) -> Result<(), String> {
    let peer: IpAddr = peer.into();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for BGP session to reach Established with {peer}"
            ));
        }
        if let Ok(p) = client.get_peer(peer).await
            && p.session_state == SessionState::Established
        {
            return Ok(());
        }
    }
}

/// Polls until the best route for `prefix` is present, then returns it.
///
/// Callers that treat a timeout as a test failure should call `.expect("…")`
/// on the return value.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the route appears in the
/// RIB.
pub async fn wait_for_route(
    client: &mut IronbgpClient,
    prefix: &str,
    timeout: Duration,
) -> Result<Route, String> {
    wait_for_route_with_diagnostics(client, prefix, timeout, None).await
}

/// Like [`wait_for_route`] but dumps the last 60 lines of `container_id`'s
/// stderr on timeout.  Use this for hard-to-diagnose e2e failures where the
/// daemon log is the only signal.
/// Like [`wait_for_route`] but dumps the last 80 lines of `container_id`'s
/// logs on timeout.  Use this for hard-to-diagnose e2e failures where the
/// daemon log is the only signal.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the route appears in the
/// RIB.
pub async fn wait_for_route_with_diagnostics(
    client: &mut IronbgpClient,
    prefix: &str,
    timeout: Duration,
    container_id: Option<&str>,
) -> Result<Route, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if tokio::time::Instant::now() > deadline {
            let diag = container_id.map(|id| {
                Command::new("docker")
                    .args(["logs", "--tail", "80", id])
                    .output()
                    .map_or_else(
                        |e| format!("<docker logs failed: {e}>"),
                        |o| {
                            let stdout = String::from_utf8_lossy(&o.stdout);
                            let stderr = String::from_utf8_lossy(&o.stderr);
                            format!("stdout:\n{stdout}\nstderr:\n{stderr}")
                        },
                    )
            });
            let msg = match diag {
                Some(logs) => format!(
                    "timed out waiting for route {prefix} to appear in RIB\n\n\
                     --- daemon logs (last 80 lines) ---\n{logs}"
                ),
                None => format!("timed out waiting for route {prefix} to appear in RIB"),
            };
            return Err(msg);
        }
        if let Ok(Some(route)) = client.get_best_route(prefix).await {
            return Ok(route);
        }
    }
}

/// Polls until the best route for `prefix` is absent (withdrawn).
///
/// Callers that treat a timeout as a test failure should call `.expect("…")`
/// on the return value.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the route is removed from
/// the RIB.
pub async fn wait_for_route_withdrawn(
    client: &mut IronbgpClient,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for route {prefix} to be withdrawn from RIB"
            ));
        }
        if let Ok(None) = client.get_best_route(prefix).await {
            return Ok(());
        }
    }
}

// ── Harness ───────────────────────────────────────────────────────────────────

/// A fully-wired test environment: isolated Docker network + `gobgpd`
/// container + `ironbgpd` container + connected [`IronbgpClient`],
/// with the BGP session already `Established`.
///
/// All resources (containers, network) are cleaned up when `Harness` drops.
///
/// # Panics
///
/// [`Harness::new`] panics if:
/// - Docker is not running.
/// - Either image has not been built (run `just e2e`).
/// - The BGP session does not reach `Established` within 15 seconds.
pub struct Harness {
    // Containers must be dropped before the network.
    // Rust drops struct fields in declaration order (top to bottom), so
    // _gobgpd and _ironbgpd drop first, then _network.
    _gobgpd: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    /// Container ID of gobgpd — used by `gobgp_announce` / `gobgp_withdraw`
    /// and by `wait_for_gobgp_rib_entry` / `wait_for_gobgp_rib_withdrawn` in
    /// origination tests that inject routes from the ironbgpd side.
    pub gobgpd_id: String,
    pub ironbgpd_id: String,
    // Keep config files alive until the containers stop.
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// IP address that gobgpd appears as to ironbgpd (its container IP on
    /// the shared Docker network).  Used in tests that assert `route.peer_address`.
    pub peer: Ipv4Addr,
    /// IP address that ironbgpd appears as to gobgpd (its container IP on
    /// the shared Docker network).  Used to query `gobgp neighbor <addr>` from
    /// inside the gobgpd container.
    pub ironbgpd_ip: Ipv4Addr,
    /// Name of the isolated Docker bridge network for this test.  Exposed so
    /// tests can call `docker network disconnect/connect` to simulate link
    /// failures without stopping containers.
    pub network_name: String,
    // Dropped LAST so the network outlives the containers using it.
    _network: DockerNetwork,
}

impl Harness {
    /// Stand up the full environment and wait for the BGP session.
    ///
    /// ironbgpd is configured with `import_default = "accept"` and
    /// `export_default = "accept"` on the GoBGP peer so that routes flow
    /// freely in both directions.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new() -> Self {
        Self::new_inner(write_daemon_config).await
    }

    /// Same as [`Self::new`] but with a short `connect_retry_time`, so
    /// ironbgpd reconnects quickly after a network-level disconnect
    /// instead of waiting the RFC-default 120 s.
    ///
    /// Use this for tests that simulate a plain TCP reset / network
    /// partition and need to observe re-establishment within a reasonable
    /// test timeout. No GR is configured on either side.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_fast_retry(retry_secs: u16) -> Self {
        Self::new_inner(move |peers| write_daemon_config_fast_retry(peers, retry_secs)).await
    }

    /// Same as [`Self::new`] but with `local_ipv6 = "2001:db8::2"` configured.
    ///
    /// Use this harness for IPv6 tests that require ironbgpd to rewrite the
    /// NEXT_HOP in outbound MP_REACH_NLRI when advertising to an eBGP peer.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_v6() -> Self {
        Self::new_inner_v6(write_daemon_config_v6).await
    }

    /// Same as [`Self::new`] but with `import_default = "accept"` and
    /// `import_default_v6 = "reject"` on the peer.
    ///
    /// Use this harness to verify that the two per-AFI import defaults are
    /// independent: IPv4 routes from GoBGP are accepted into the Loc-RIB while
    /// IPv6 routes from the same peer are blocked at the import gate.
    ///
    /// `local_ipv6 = "2001:db8::2"` is included so the MP_REACH_NLRI next-hop
    /// rewrite works for outbound IPv6 advertisements (if any).
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_v6_reject_policy() -> Self {
        Self::new_inner(write_daemon_config_ipv4_accept_ipv6_reject).await
    }

    /// Same as [`Self::new_v6`] but with `export_default = "reject"` on the peer.
    ///
    /// Regression coverage for the IPv6 export-policy fix (CHANGELOG.md
    /// 2026-07-02): use this harness to verify that `export_default = "reject"`
    /// actually blocks IPv6 route propagation over a real BGP session, not
    /// just at the unit-test level.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_v6_export_reject() -> Self {
        Self::new_inner_v6(write_daemon_config_v6_export_reject).await
    }

    /// Same as [`Self::new`] but with **no** import or export policy on the peer.
    ///
    /// For an eBGP peer this activates RFC 8212 defaults: both import and
    /// export default to `Reject`.  Use this harness to assert that routes
    /// are blocked when no policy explicitly permits them.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_rfc8212() -> Self {
        Self::new_inner(write_daemon_config_no_policy).await
    }

    /// Stand up ironbgpd with `graceful_restart_time` set.
    ///
    /// Identical to [`Self::new`] except ironbgpd advertises the
    /// GracefulRestart capability with `restart_time = restart_secs` and both
    /// IPv4/IPv6 unicast families marked `forwarding_preserved`.
    ///
    /// Use this harness for RFC 4724 §3 helper-role tests that verify the
    /// upstream peer holds our routes during a restart window.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_gr(restart_secs: u16) -> Self {
        Self::new_inner(move |peers| write_daemon_config_gr(peers, restart_secs)).await
    }

    /// Stand up ironbgpd with `graceful_restart_time` set and `restarting = true`.
    ///
    /// Like [`Self::new_gr`] but also sets the RFC 4724 §3 Restart State (R) bit
    /// in the initial OPEN.  Use this to verify that GoBGP observes R=1 from us.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_gr_restarting(restart_secs: u16) -> Self {
        Self::new_inner(move |peers| write_daemon_config_gr_restarting(peers, restart_secs)).await
    }

    /// Stand up ironbgpd with a GoBGP peer whose GR `restart-time` is set
    /// to `peer_restart_secs`.
    ///
    /// Ironbgpd does **not** need its own `graceful_restart_time` configured
    /// for Phase 2 to work — only the peer's advertised capability matters.
    /// Use a short value (e.g. 10) so GR windows expire quickly in tests.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_gr_peer(peer_restart_secs: u16) -> Self {
        Self::new_inner_with_gobgp_config(
            move || write_gobgp_config_with_restart_time(peer_restart_secs),
            write_daemon_config,
        )
        .await
    }

    /// Stand up a harness for RFC 8538 notification-mode GR testing.
    ///
    /// Both sides are configured with the N-bit:
    /// - GoBGP: `graceful-restart.enabled = true`, `notification-enabled = true`,
    ///   `restart-time = peer_restart_secs`
    /// - ironbgpd: `graceful_restart_time = peer_restart_secs` (sets N-bit)
    ///
    /// Use a short `peer_restart_secs` (e.g. 10) so the GR window expires quickly
    /// in tests.  With this harness, `docker stop` (SIGTERM → CEASE NOTIFICATION)
    /// triggers a GR window instead of an immediate flush.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_rfc8538_gr(peer_restart_secs: u16) -> Self {
        Self::new_inner_with_gobgp_config(
            move || write_gobgp_config_with_notification_and_restart_time(peer_restart_secs),
            move |peers| write_daemon_config_gr(peers, peer_restart_secs),
        )
        .await
    }

    /// Graceful Restart on both sides, Restart Time `restart_secs`, with the
    /// daemon's `shutdown_mode` set, for what a stop leaves the peer holding.
    ///
    /// ironbgpd always sets the RFC 8538 "N" bit when it advertises a
    /// Restart Time, so `peer_n_bit` decides whether "N" is exchanged.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_gr_shutdown(
        restart_secs: u16,
        shutdown_mode: &'static str,
        peer_n_bit: bool,
    ) -> Self {
        Self::new_inner_with_gobgp_config(
            move || {
                if peer_n_bit {
                    write_gobgp_config_with_notification_and_restart_time(restart_secs)
                } else {
                    write_gobgp_config_with_restart_time(restart_secs)
                }
            },
            move |peers| write_daemon_config_gr_shutdown(peers, restart_secs, shutdown_mode),
        )
        .await
    }

    /// Disconnect the GoBGP container from the test network without stopping it.
    ///
    /// This sends nothing on the TCP connection, so both speakers still hold
    /// an established session until a hold timer expires; a test that needs
    /// the session lost must wait for that.  For an immediate TCP drop use
    /// [`GrReconnectHarness`].  The GoBGP process keeps running; its in-memory
    /// RIB is intact.  Call [`Self::reconnect_gobgp`] to restore network
    /// access with the same IP.
    ///
    /// # Panics
    ///
    /// Panics if `docker network disconnect` fails.
    pub fn disconnect_gobgp(&self) {
        let status = Command::new("docker")
            .args(["network", "disconnect", &self.network_name, &self.gobgpd_id])
            .status()
            .expect("docker network disconnect gobgpd");
        assert!(
            status.success(),
            "docker network disconnect failed: {status}"
        );
    }

    /// Reconnect the GoBGP container to the test network with its original IP.
    ///
    /// Must be called after [`Self::disconnect_gobgp`].  Uses `--ip` to
    /// restore the same address, so ironbgpd's peer config still matches.
    ///
    /// # Panics
    ///
    /// Panics if `docker network connect` fails.
    pub fn reconnect_gobgp(&self) {
        let status = Command::new("docker")
            .args([
                "network",
                "connect",
                "--ip",
                &self.peer.to_string(),
                &self.network_name,
                &self.gobgpd_id,
            ])
            .status()
            .expect("docker network connect gobgpd");
        assert!(status.success(), "docker network connect failed: {status}");
    }

    /// Internal constructor — spins up one GoBGP + one ironbgpd container.
    ///
    /// `make_cfg` is the config-writing function (or closure) that produces the
    /// ironbgpd TOML.  The caller chooses the policy / feature variant.
    async fn new_inner(make_cfg: impl Fn(&[(Ipv4Addr, u32)]) -> NamedTempFile) -> Self {
        Self::new_inner_with_gobgp_config(write_gobgp_config, make_cfg).await
    }

    /// Like [`new_inner`] but also accepts a `gobgpd_cfg_fn` for tests that
    /// need a non-default GoBGP configuration (e.g. a custom restart-time).
    async fn new_inner_with_gobgp_config(
        gobgpd_cfg_fn: impl Fn() -> NamedTempFile,
        make_cfg: impl Fn(&[(Ipv4Addr, u32)]) -> NamedTempFile,
    ) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        // Create an isolated network for this test so containers from
        // different tests don't interfere.  Use an explicit subnet so that
        // `docker network connect --ip` works (Docker requires a user-configured
        // subnet for static IP assignment).
        let network_name = format!("ironbgp-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // Write gobgpd config.
        let gobgpd_config = gobgpd_cfg_fn();
        let gobgpd_config_path = gobgpd_config
            .path()
            .to_str()
            .expect("gobgpd config path is valid UTF-8")
            .to_owned();

        // Start gobgpd.  The HEALTHCHECK in the Dockerfile ensures `start()`
        // only returns once gobgpd's gRPC API is accepting connections.
        let gobgpd = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd container");

        let gobgpd_container_id = gobgpd.id().to_owned();

        // Discover gobgpd's IP on the shared network.  ironbgpd's
        // PeerConfig.address is Ipv4Addr, so we need the real IP.
        let gobgpd_addr = container_network_ip(&gobgpd_container_id, &network_name);

        // Write ironbgpd config referencing gobgpd's container IP.
        let ironbgpd_config = make_cfg(&[(gobgpd_addr, 65001)]);
        let ironbgpd_config_path = ironbgpd_config
            .path()
            .to_str()
            .expect("ironbgpd config path is valid UTF-8")
            .to_owned();

        // Start ironbgpd.  Map its internal gRPC port to a fixed host port
        // using with_mapped_port so we bypass the PortNotExposed issue that
        // testcontainers exhibits on macOS (Docker Desktop returns HostIp=""
        // in port bindings, which the library cannot parse).
        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        // Connect the management client to ironbgpd's host-mapped gRPC port.
        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient");

        // Wait for the BGP session.  gobgpd is passive (never initiates), so
        // ironbgpd dials it.  Both containers are on the same bridge network
        // so the TCP connection goes container-to-container — no proxy involved.
        wait_for_established(&mut client, gobgpd_addr, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        let ironbgpd_container_id = ironbgpd.id().to_owned();

        // Discover ironbgpd's container IP so tests can reference it as a
        // GoBGP neighbor address (GoBGP keys its neighbor table by source IP).
        let ironbgpd_ip = container_network_ip(&ironbgpd_container_id, &network_name);

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            gobgpd_id: gobgpd_container_id,
            ironbgpd_id: ironbgpd_container_id,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            peer: gobgpd_addr,
            ironbgpd_ip,
            network_name,
            _network: network,
        }
    }

    /// Like [`new_inner`] but creates the Docker network with `--ipv6` so that
    /// containers receive link-local IPv6 addresses.  Required for tests that
    /// use `gobgp_link_local_v6()` as a BGP next-hop.
    async fn new_inner_v6(make_cfg: impl Fn(&[(Ipv4Addr, u32)]) -> NamedTempFile) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-test-{test_id}");
        // Use a per-test ULA prefix so parallel tests don't collide.
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::ULA);

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config
            .path()
            .to_str()
            .expect("gobgpd config path is valid UTF-8")
            .to_owned();

        let gobgpd = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-v6-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd container");

        let gobgpd_container_id = gobgpd.id().to_owned();
        let gobgpd_addr = container_network_ip(&gobgpd_container_id, &network_name);

        let ironbgpd_config = make_cfg(&[(gobgpd_addr, 65001)]);
        let ironbgpd_config_path = ironbgpd_config
            .path()
            .to_str()
            .expect("ironbgpd config path is valid UTF-8")
            .to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-v6-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient");

        wait_for_established(&mut client, gobgpd_addr, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        let ironbgpd_container_id = ironbgpd.id().to_owned();
        let ironbgpd_ip = container_network_ip(&ironbgpd_container_id, &network_name);

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            gobgpd_id: gobgpd_container_id,
            ironbgpd_id: ironbgpd_container_id,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            peer: gobgpd_addr,
            ironbgpd_ip,
            network_name,
            _network: network,
        }
    }

    /// Announce a prefix from GoBGP into ironbgpd's RIB.
    ///
    /// Runs `gobgp global rib add <prefix> nexthop <nexthop>` inside the
    /// gobgpd container via `docker exec`.  GoBGP's gRPC API is never mapped
    /// to the host; all CLI access goes through the container directly.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_announce(&self, prefix: &str, nexthop: &str) {
        // Pass `origin igp` explicitly: GoBGP defaults to INCOMPLETE for
        // manually injected routes, but the test suite validates IGP origin
        // handling throughout.
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp announce");
        assert!(status.success(), "gobgp announce {prefix} failed: {status}");
    }

    /// Withdraw a prefix from GoBGP.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_withdraw(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args(["gobgp", "global", "rib", "del", prefix])
            .status()
            .expect("docker exec gobgp withdraw");
        assert!(status.success(), "gobgp withdraw {prefix} failed: {status}");
    }

    /// Withdraw an IPv6 prefix from GoBGP's RIB (AFI/SAFI = ipv6-unicast).
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_withdraw_v6(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args(["gobgp", "global", "rib", "del", prefix, "-a", "ipv6"])
            .status()
            .expect("docker exec gobgp withdraw ipv6");
        assert!(
            status.success(),
            "gobgp withdraw_v6 {prefix} failed: {status}"
        );
    }

    /// Returns the link-local IPv6 address (`fe80::…`) of the GoBGP container's
    /// primary network interface.
    ///
    /// Docker containers always receive a link-local address via SLAAC even when
    /// IPv6 is not explicitly enabled on the Docker network.  This address is
    /// always on-link from ironbgpd's perspective, making it the correct
    /// next-hop to use when testing IPv6 route reception over an IPv4 TCP session.
    ///
    /// # Panics
    ///
    /// Panics if the container has no link-local IPv6 address.
    pub fn gobgp_link_local_v6(&self) -> String {
        let out = Command::new("docker")
            .args([
                "exec",
                &self.gobgpd_id,
                "ip",
                "-6",
                "addr",
                "show",
                "scope",
                "link",
            ])
            .output()
            .expect("docker exec ip -6 addr show scope link");
        let text = String::from_utf8_lossy(&out.stdout);
        // Extract `fe80::…/64` then strip the prefix-length suffix.
        for token in text.split_whitespace() {
            if token.starts_with("fe80::") {
                return token
                    .split('/')
                    .next()
                    .expect("addr token has prefix-length")
                    .to_owned();
            }
        }
        panic!(
            "GoBGP container {id} has no link-local IPv6 address; ip -6 output:\n{text}",
            id = self.gobgpd_id
        );
    }

    /// Announce an IPv6 prefix into GoBGP's RIB (AFI/SAFI = ipv6-unicast).
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_announce_v6(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp", "-a",
                "ipv6",
            ])
            .status()
            .expect("docker exec gobgp announce ipv6");
        assert!(
            status.success(),
            "gobgp announce_v6 {prefix} failed: {status}"
        );
    }
}

// ── Outbound advertisement helpers ────────────────────────────────────────────

/// Polls `gobgp global rib` inside `container_id` until `prefix` appears.
///
/// Used to verify that a prefix announced by ironbgpd has been received
/// and installed by a GoBGP sink peer.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix appears.
pub async fn wait_for_gobgp_rib_entry(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for prefix {prefix} to appear in GoBGP global RIB"
            ));
        }
        let out = Command::new("docker")
            .args(["exec", container_id, "gobgp", "global", "rib"])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// Polls `gobgp global rib -a ipv6` inside `container_id` until `prefix` appears.
///
/// IPv6-specific variant of [`wait_for_gobgp_rib_entry`].
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix appears.
pub async fn wait_for_gobgp_rib_entry_v6(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for IPv6 prefix {prefix} to appear in GoBGP global RIB"
            ));
        }
        let out = Command::new("docker")
            .args(["exec", container_id, "gobgp", "global", "rib", "-a", "ipv6"])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// Reads one `gobgp [-a FAMILY] global rib -j` observation: whether `prefix`
/// is in GoBGP's global RIB.
///
/// Only a successful run that printed a JSON object counts as an observation
/// (`cmd/gobgp/neighbor.go` in GoBGP 4.6.0 and in 4.12.0, the version CI
/// runs, prints `map[prefix]Destination`, so an empty RIB is `{}`). A failed
/// `docker exec` or `gobgp` run, or output that is not that object, is an
/// error: losing the observer is not evidence that a route was withdrawn.
///
/// # Errors
///
/// Returns `Err(String)` when `success` is false or `stdout` is not a JSON
/// object.
pub fn gobgp_rib_holds(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
    prefix: &str,
) -> Result<bool, String> {
    if !success {
        return Err(format!(
            "`gobgp global rib` failed; stderr: {}",
            String::from_utf8_lossy(stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(stdout);
    match serde_json::from_str::<serde_json::Value>(text.trim()) {
        Ok(serde_json::Value::Object(rib)) => Ok(rib.contains_key(prefix)),
        Ok(_) | Err(_) => Err(format!(
            "`gobgp global rib -j` printed no RIB object: {:?}",
            text.trim()
        )),
    }
}

/// The command [`wait_for_gobgp_rib_withdrawn`] and its variants run to reach
/// GoBGP, before the `exec CONTAINER gobgp ...` arguments. Tests of the
/// deadline contract put a shell script in its place.
const DOCKER: &[&str] = &["docker"];

/// Runs `gobgp global rib -j` (with `-a ipv6` for IPv6) in `container_id`
/// once, through `command` (normally [`DOCKER`]), and says whether `prefix`
/// is there ([`gobgp_rib_holds`]).
///
/// The run is given `budget`. If it has not finished by then, it is killed and
/// reaped, and the observation is an error: an observer that cannot answer in
/// time says nothing about the route.
async fn observe_gobgp_rib(
    command: &[&str],
    container_id: &str,
    prefix: &str,
    ipv6: bool,
    budget: Duration,
) -> Result<bool, String> {
    use tokio::io::AsyncReadExt as _;

    let (program, leading) = command.split_first().expect("a command to run");
    let mut args = leading.to_vec();
    args.extend(["exec", container_id, "gobgp", "global", "rib", "-j"]);
    if ipv6 {
        args.extend(["-a", "ipv6"]);
    }
    let mut child = tokio::process::Command::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Should this future itself be dropped mid-run.
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("could not run docker exec in {container_id}: {e}"))?;
    let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else {
        unreachable!("both are piped");
    };
    let run = async {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (read_out, read_err, status) = tokio::join!(
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err),
            child.wait(),
        );
        read_out
            .and(read_err)
            .and(status)
            .map(|status| (status, out, err))
    };
    let finished = tokio::time::timeout(budget, run).await;
    let Ok(finished) = finished else {
        // Kill and reap; the run's own outcome no longer matters.
        let _ = child.kill().await;
        return Err(format!(
            "observing {prefix} in {container_id}: `docker exec gobgp global rib` did not \
             finish within the {budget:?} left before the deadline; killed it"
        ));
    };
    let (status, out, err) =
        finished.map_err(|e| format!("could not run docker exec in {container_id}: {e}"))?;
    gobgp_rib_holds(status.success(), &out, &err, prefix)
        .map_err(|e| format!("observing {prefix} in {container_id}: {e}"))
}

/// Polls through `command` until an observation shows `prefix` absent.
///
/// Absence counts only from an observation that both started and finished
/// by `deadline`: GoBGP's answer then describes its RIB no later than the
/// deadline. One that finishes later proves nothing about the deadline (a
/// withdrawal could have come from the RFC 4724 §4.2 Restart Time expiring
/// instead), so it is an error, as is a deadline that passes before an
/// observation can start. Each run is killed if it is still going at the
/// deadline.
async fn wait_for_absent(
    command: &[&str],
    container_id: &str,
    prefix: &str,
    ipv6: bool,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    let mut seen_present = false;
    loop {
        let started = tokio::time::Instant::now();
        if started >= deadline {
            return Err(if seen_present {
                format!("prefix {prefix} was still in GoBGP's global RIB at the deadline")
            } else {
                format!("the deadline passed before {prefix} could be observed in GoBGP's RIB")
            });
        }
        let present =
            observe_gobgp_rib(command, container_id, prefix, ipv6, deadline - started).await?;
        let finished = tokio::time::Instant::now();
        if finished > deadline {
            return Err(format!(
                "the observation of {prefix} in GoBGP's RIB finished {:?} after the \
                 deadline; it cannot show the state at the deadline",
                finished - deadline
            ));
        }
        if !present {
            return Ok(());
        }
        seen_present = true;
        tokio::time::sleep(Duration::from_millis(500).min(deadline - finished)).await;
    }
}

/// Polls `gobgp global rib` until `prefix` is absent (withdrawn from the RIB).
///
/// Absence counts only from a successful observation ([`gobgp_rib_holds`])
/// that started and finished before `timeout` ran out; a later one is an
/// error, not a success.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires with the prefix still present,
/// if an observation is still running or finishes after it (the run is
/// killed at the deadline), or as soon as the RIB cannot be observed (Docker
/// cannot be run, the container or `gobgp` fails, or the output cannot be
/// read).
pub async fn wait_for_gobgp_rib_withdrawn(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    wait_for_gobgp_rib_withdrawn_by(container_id, prefix, tokio::time::Instant::now() + timeout)
        .await
}

/// [`wait_for_gobgp_rib_withdrawn`] with a deadline fixed by the caller, so
/// that it can be measured from the event the withdrawal must follow.
///
/// # Errors
///
/// As [`wait_for_gobgp_rib_withdrawn`].
pub async fn wait_for_gobgp_rib_withdrawn_by(
    container_id: &str,
    prefix: &str,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    wait_for_absent(DOCKER, container_id, prefix, false, deadline).await
}

/// Polls `gobgp global rib -a ipv6` until `prefix` is absent (withdrawn).
///
/// IPv6-specific variant of [`wait_for_gobgp_rib_withdrawn`].
///
/// # Errors
///
/// As [`wait_for_gobgp_rib_withdrawn`].
pub async fn wait_for_gobgp_rib_withdrawn_v6(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    wait_for_absent(
        DOCKER,
        container_id,
        prefix,
        true,
        tokio::time::Instant::now() + timeout,
    )
    .await
}

/// Checks `gobgp neighbor ADDR -j` output for a negotiated Graceful Restart
/// in which GoBGP is the Receiving Speaker for IPv4 unicast: GoBGP advertised
/// the capability itself, and received it from the neighbor with IPv4 unicast
/// among its families. RFC 4724 §4.2: "When the Receiving Speaker detects
/// termination of the TCP session for a BGP session with a peer that has
/// advertised the Graceful Restart Capability, it MUST retain the routes
/// received from the peer for all the address families that were previously
/// received in the Graceful Restart Capability".
///
/// GoBGP 4.6.0 and 4.12.0 (the version CI runs) print the `api.Peer` with
/// `encoding/json`, so a capability is
/// `{"Cap":{"GracefulRestart":{"time":..,"tuples":[{"family":{"afi":1,"safi":1}}]}}}`
/// under `state.remote_cap` / `state.local_cap`.
///
/// # Errors
///
/// Returns `Err(String)` if the JSON cannot be read or the capability is not
/// on both sides.
pub fn gobgp_gr_negotiated_for_ipv4_unicast(json: &str) -> Result<(), String> {
    let peer: serde_json::Value = serde_json::from_str(json.trim())
        .map_err(|e| format!("`gobgp neighbor -j` output is not JSON ({e}): {json:?}"))?;
    let graceful_restart = |side: &str| -> Vec<serde_json::Value> {
        peer["state"][side]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|cap| cap["Cap"].get("GracefulRestart").cloned())
            .collect()
    };
    if graceful_restart("local_cap").is_empty() {
        return Err(format!("GoBGP did not advertise Graceful Restart: {json}"));
    }
    let ipv4_unicast = graceful_restart("remote_cap").iter().any(|gr| {
        gr["tuples"].as_array().into_iter().flatten().any(|t| {
            t["family"]["afi"].as_u64() == Some(1) && t["family"]["safi"].as_u64() == Some(1)
        })
    });
    if ipv4_unicast {
        Ok(())
    } else {
        Err(format!(
            "GoBGP did not receive Graceful Restart for IPv4 unicast from the neighbor: {json}"
        ))
    }
}

// ── TwoPeerHarness ────────────────────────────────────────────────────────────

/// A two-peer test environment for verifying outbound advertisement:
///
/// ```text
/// GoBGP-source (AS 65003) ──BGP──► ironbgpd (AS 65002) ──BGP──► GoBGP-sink (AS 65001)
/// ```
///
/// ironbgpd dials both GoBGP containers on the same Docker bridge network.
/// Tests call [`TwoPeerHarness::source_announce`] to inject a route at the
/// source, then poll [`wait_for_gobgp_rib_entry`] on the sink container to
/// confirm ironbgpd forwarded it.
///
/// # Panics
///
/// [`TwoPeerHarness::new`] panics if Docker is not running, either image is
/// missing, or either BGP session does not establish within 30 seconds.
pub struct TwoPeerHarness {
    _gobgpd_sink: ContainerAsync<GenericImage>,
    _gobgpd_source: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _sink_config: NamedTempFile,
    _source_config: NamedTempFile,
    _daemon_config: NamedTempFile,
    /// Container ID of GoBGP-source — used for `source_announce` / `source_withdraw`.
    pub source_id: String,
    /// Container ID of GoBGP-sink — pass to [`wait_for_gobgp_rib_entry`].
    pub sink_id: String,
    /// IP of the GoBGP-sink container (the `peer` address as seen by ironbgpd).
    pub sink_peer: Ipv4Addr,
    /// ironbgpd management client.
    pub client: IronbgpClient,
    _network: DockerNetwork,
}

impl TwoPeerHarness {
    /// Stand up the full two-peer environment and wait for both BGP sessions.
    ///
    /// ironbgpd is configured with `import_default = "accept"` and
    /// `export_default = "accept"` on both peers so routes flow freely from
    /// source through to sink.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or either BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new() -> Self {
        Self::new_inner(write_daemon_config).await
    }

    /// Same as [`Self::new`] but with `import_default = "accept"` and **no**
    /// `export_default` on either peer.
    ///
    /// Routes from GoBGP-source are accepted into ironbgpd's Loc-RIB, but
    /// the RFC 8212 eBGP export default (`Reject`) prevents ironbgpd from
    /// re-advertising them to GoBGP-sink.  Use this harness to assert that the
    /// export-policy default actually suppresses advertisements.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing, or either BGP
    /// session does not reach `Established` within 30 seconds.
    pub async fn new_no_export_policy() -> Self {
        Self::new_inner(write_daemon_config_import_only).await
    }

    /// Internal constructor — spins up GoBGP-sink + GoBGP-source + ironbgpd.
    ///
    /// `make_cfg` is the config-writing function that produces the ironbgpd
    /// TOML.  The caller chooses the policy variant.
    async fn new_inner(make_cfg: fn(&[(Ipv4Addr, u32)]) -> NamedTempFile) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-test-{test_id}");
        let network = DockerNetwork::create(network_name.clone());

        // ── GoBGP-sink (AS 65001) ─────────────────────────────────────────────
        let sink_config = write_gobgp_config();
        let sink_config_path = sink_config.path().to_str().unwrap().to_owned();

        let gobgpd_sink = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-sink-{test_id}"))
            .with_mount(Mount::bind_mount(
                sink_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-sink container");

        let sink_id = gobgpd_sink.id().to_owned();
        let sink_addr = container_network_ip(&sink_id, &network_name);

        // ── GoBGP-source (AS 65003) ───────────────────────────────────────────
        let source_config = write_gobgp_source_config();
        let source_config_path = source_config.path().to_str().unwrap().to_owned();

        let gobgpd_source = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-source-{test_id}"))
            .with_mount(Mount::bind_mount(
                source_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-source container");

        let source_id = gobgpd_source.id().to_owned();
        let source_addr = container_network_ip(&source_id, &network_name);

        // ── ironbgpd (dials both peers) ────────────────────────────────────
        let daemon_config = make_cfg(&[(sink_addr, 65001), (source_addr, 65003)]);
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient");

        // Wait for both BGP sessions to establish.
        wait_for_established(&mut client, sink_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with sink did not reach Established within 30 s");
        wait_for_established(&mut client, source_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with source did not reach Established within 30 s");

        Self {
            _gobgpd_sink: gobgpd_sink,
            _gobgpd_source: gobgpd_source,
            _ironbgpd: ironbgpd,
            _sink_config: sink_config,
            _source_config: source_config,
            _daemon_config: daemon_config,
            source_id,
            sink_id,
            sink_peer: sink_addr,
            client,
            _network: network,
        }
    }

    /// Announce a prefix from GoBGP-source into ironbgpd.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn source_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.source_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp source announce");
        assert!(
            status.success(),
            "gobgp source announce {prefix} failed: {status}"
        );
    }

    /// Withdraw a prefix from GoBGP-source.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn source_withdraw(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.source_id])
            .args(["gobgp", "global", "rib", "del", prefix])
            .status()
            .expect("docker exec gobgp source withdraw");
        assert!(
            status.success(),
            "gobgp source withdraw {prefix} failed: {status}"
        );
    }
}

// ── RrHarness ────────────────────────────────────────────────────────────────

/// Writes the gobgpd config for an **iBGP** peer of a route reflector.
///
/// The peer runs in AS 65002 (same as ironbgpd) and uses passive-mode so
/// ironbgpd dials it.  `router_id` distinguishes the two GoBGP instances.
fn write_gobgp_ibgp_config(router_id: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp ibgp config");
    write!(
        f,
        r#"
[global.config]
  as        = 65002
  router-id = "{router_id}"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = 65002
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp ibgp config");
    f
}

/// Writes the ironbgpd config for a route-reflector test.
///
/// `client_ip` is configured with `is_rr_client = true`; `non_client_ip` is a
/// plain iBGP peer (no `is_rr_client`).  Both peers use accept-all import and
/// export policy so routes flow freely through the reflector.
fn write_daemon_config_rr(
    client_ip: Ipv4Addr,
    non_client_ip: Ipv4Addr,
    grpc_port: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd rr config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {grpc_port}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{client_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65002
import_default = "accept"
export_default = "accept"
is_rr_client   = true

[[peers]]
address        = "{non_client_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65002
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd rr config");
    f
}

/// A route-reflector test environment.
///
/// ```text
/// GoBGP-client (AS 65002, RR client) ──iBGP──► ironbgpd (AS 65002, RR)
///                                                       │
///                                              iBGP (non-client)
///                                                       │
///                                            GoBGP-non-client (AS 65002)
/// ```
///
/// ironbgpd acts as the route reflector.  GoBGP-client has
/// `is_rr_client = true`; GoBGP-non-client does not.  RFC 4456 §8 requires
/// that routes received from a client are reflected to all other peers
/// (both clients and non-clients).
///
/// # Panics
///
/// [`RrHarness::new`] panics if Docker is not running, any image is missing,
/// or any BGP session does not reach `Established` within 30 seconds.
pub struct RrHarness {
    _gobgpd_client: ContainerAsync<GenericImage>,
    _gobgpd_non_client: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _client_config: NamedTempFile,
    _non_client_config: NamedTempFile,
    _daemon_config: NamedTempFile,
    /// Container ID of GoBGP-client — use to announce routes.
    pub client_id: String,
    /// Container ID of GoBGP-non-client — poll to verify reflected routes.
    pub non_client_id: String,
    /// IP of GoBGP-client as seen by ironbgpd.
    pub client_peer: Ipv4Addr,
    /// IP of GoBGP-non-client as seen by ironbgpd.
    pub non_client_peer: Ipv4Addr,
    /// IP of ironbgpd on the Docker bridge — what peers see as ironbgpd's
    /// address. This is the value that `next_hop_self` rewrites NEXT_HOP to.
    pub ironbgpd_addr: Ipv4Addr,
    /// ironbgpd management client.
    pub client: IronbgpClient,
    _network: DockerNetwork,
}

impl RrHarness {
    /// Stand up the route-reflector environment and wait for both iBGP sessions.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-test-rr-{test_id}");
        let network = DockerNetwork::create(network_name.clone());

        // ── GoBGP-client (iBGP RR client) ────────────────────────────────────
        let client_config = write_gobgp_ibgp_config("1.0.0.1");
        let client_config_path = client_config.path().to_str().unwrap().to_owned();

        let gobgpd_client = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-rr-client-{test_id}"))
            .with_mount(Mount::bind_mount(
                client_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-rr-client container");

        let client_id = gobgpd_client.id().to_owned();
        let client_addr = container_network_ip(&client_id, &network_name);

        // ── GoBGP-non-client (plain iBGP peer) ───────────────────────────────
        let non_client_config = write_gobgp_ibgp_config("1.0.0.3");
        let non_client_config_path = non_client_config.path().to_str().unwrap().to_owned();

        let gobgpd_non_client = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-rr-non-client-{test_id}"))
            .with_mount(Mount::bind_mount(
                non_client_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-rr-non-client container");

        let non_client_id = gobgpd_non_client.id().to_owned();
        let non_client_addr = container_network_ip(&non_client_id, &network_name);

        // ── ironbgpd (route reflector) ─────────────────────────────────────
        let daemon_config =
            write_daemon_config_rr(client_addr, non_client_addr, IRONBGPD_GRPC_PORT);
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-rr-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd rr container");

        let ironbgpd_id = ironbgpd.id().to_owned();
        let ironbgpd_addr = container_network_ip(&ironbgpd_id, &network_name);

        let mut management = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient");

        wait_for_established(&mut management, client_addr, Duration::from_secs(30))
            .await
            .expect("iBGP session with rr-client did not reach Established within 30 s");
        wait_for_established(&mut management, non_client_addr, Duration::from_secs(30))
            .await
            .expect("iBGP session with rr-non-client did not reach Established within 30 s");

        Self {
            _gobgpd_client: gobgpd_client,
            _gobgpd_non_client: gobgpd_non_client,
            _ironbgpd: ironbgpd,
            _client_config: client_config,
            _non_client_config: non_client_config,
            _daemon_config: daemon_config,
            client_id,
            non_client_id,
            client_peer: client_addr,
            non_client_peer: non_client_addr,
            ironbgpd_addr,
            client: management,
            _network: network,
        }
    }

    /// Announce a prefix from GoBGP-client (the RR client) into ironbgpd.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn client_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.client_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp client announce");
        assert!(
            status.success(),
            "gobgp rr-client announce {prefix} failed: {status}"
        );
    }

    /// Announce a prefix from GoBGP-non-client into ironbgpd.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn non_client_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.non_client_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp non-client announce");
        assert!(
            status.success(),
            "gobgp rr-non-client announce {prefix} failed: {status}"
        );
    }
}

/// Returns the NEXT_HOP address that GoBGP stored for `prefix` in its global
/// RIB, or `None` if the prefix is absent or the output cannot be parsed.
///
/// Uses `gobgp global rib` inside the container, which prints one route per
/// line: `*> <prefix> <next-hop> …`.  The next-hop is the second field on the
/// prefix line, which is exactly what was written in the received UPDATE's
/// NEXT_HOP attribute.
#[must_use]
pub fn get_gobgp_next_hop(container_id: &str, prefix: &str) -> Option<std::net::Ipv4Addr> {
    let out = Command::new("docker")
        .args(["exec", container_id, "gobgp", "global", "rib"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        // Lines look like: `*> 10.100.0.0/16        172.16.0.1     …`
        if line.contains(prefix) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // fields[0] = "*>", fields[1] = prefix, fields[2] = next-hop
            if fields.len() >= 3 {
                return fields[2].parse().ok();
            }
        }
    }
    None
}

// ── GrIpv6ObserverHarness ─────────────────────────────────────────────────────

/// Test harness for RFC 4724 §4.2 IPv6 GR deadline-expiry re-propagation.
///
/// Topology:
///
/// ```text
/// GoBGP-source (AS 65001, GR-capable, restart_time=N) ──eBGP──► ironbgpd (AS 65002)
///                                                                       │
///                                                                    eBGP
///                                                                       │
///                                                             GoBGP-observer (AS 65003)
/// ```
///
/// GoBGP-source announces an IPv6-only prefix; ironbgpd installs it and
/// re-advertises it to GoBGP-observer over a real BGP session. When
/// GoBGP-source is killed uncleanly and its GR restart window expires,
/// ironbgpd must send a real BGP WITHDRAW for that prefix to
/// GoBGP-observer — not just remove it from its own Loc-RIB (regression
/// coverage for the `on_gr_deadline_expired` IPv6 fix, CHANGELOG.md
/// 2026-07-03).
///
/// GoBGP-observer uses a distinct AS (65003, via [`write_gobgp_config_with_as`])
/// rather than reusing GoBGP-source's AS 65001. Both peers sharing 65001 was
/// tried first and produced a confusing failure: ironbgpd correctly
/// re-advertised the route (confirmed via its own outbound decision and
/// `flush_pending` logs), but GoBGP-observer's own AS_PATH loop-prevention
/// silently discarded it on receipt, since the AS_PATH already contained
/// 65001 from the originating hop — RFC 4271 §9.1.2 working as designed, not
/// an ironbgpd bug. A distinct AS avoids that entirely.
///
/// # Panics
///
/// [`GrIpv6ObserverHarness::new`] panics if Docker is not running, either
/// image is missing, or either BGP session does not reach `Established`
/// within 30 seconds.
pub struct GrIpv6ObserverHarness {
    _source: ContainerAsync<GenericImage>,
    _observer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _source_config: NamedTempFile,
    _observer_config: NamedTempFile,
    _daemon_config: NamedTempFile,
    /// Container ID of GoBGP-source — killed with SIGKILL to trigger the GR window.
    pub source_id: String,
    /// Container ID of GoBGP-observer — polled to verify the real WITHDRAW.
    pub observer_id: String,
    /// IP of GoBGP-observer as seen by ironbgpd — use with `get_peer` to
    /// query ironbgpd's own view of that session.
    pub observer_addr: Ipv4Addr,
    /// Container ID of ironbgpd — used to dump logs on test failure.
    pub ironbgpd_id: String,
    pub client: IronbgpClient,
    _network: DockerNetwork,
}

impl GrIpv6ObserverHarness {
    /// Stand up both eBGP sessions and wait for both to reach Established.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new(restart_secs: u16) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-gr-v6-obs-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::ULA);

        // ── GoBGP-source (GR-capable, will be killed) ────────────────────────
        let source_config = write_gobgp_config_with_restart_time(restart_secs);
        let source_config_path = source_config
            .path()
            .to_str()
            .expect("source config path is valid UTF-8")
            .to_owned();

        let source = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-gr-v6-source-{test_id}"))
            .with_mount(Mount::bind_mount(
                source_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-gr-v6-source container");
        let source_id = source.id().to_owned();
        let source_addr = container_network_ip(&source_id, &network_name);

        // ── GoBGP-observer (distinct AS, observes the withdrawal) ────────────
        // AS 65003, not the source's 65001 — see struct docs for why sharing
        // an AS breaks this test via GoBGP's own AS_PATH loop-prevention.
        let observer_config = write_gobgp_config_with_as(65003);
        let observer_config_path = observer_config
            .path()
            .to_str()
            .expect("observer config path is valid UTF-8")
            .to_owned();

        let observer = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-gr-v6-observer-{test_id}"))
            .with_mount(Mount::bind_mount(
                observer_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-gr-v6-observer container");
        let observer_id = observer.id().to_owned();
        let observer_addr = container_network_ip(&observer_id, &network_name);

        // ── ironbgpd ───────────────────────────────────────────────────────
        let daemon_config = write_daemon_config_gr_v6_observer(
            source_addr,
            65001,
            restart_secs,
            observer_addr,
            65003,
        );
        let daemon_config_path = daemon_config
            .path()
            .to_str()
            .expect("daemon config path is valid UTF-8")
            .to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-gr-v6-obs-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd gr-v6-observer container");

        let ironbgpd_id = ironbgpd.id().to_owned();

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for GrIpv6ObserverHarness");

        wait_for_established(&mut client, source_addr, Duration::from_secs(30))
            .await
            .expect("GR-source session did not reach Established within 30 s");
        wait_for_established(&mut client, observer_addr, Duration::from_secs(30))
            .await
            .expect("observer session did not reach Established within 30 s");

        Self {
            _source: source,
            _observer: observer,
            _ironbgpd: ironbgpd,
            ironbgpd_id,
            _source_config: source_config,
            _observer_config: observer_config,
            _daemon_config: daemon_config,
            source_id,
            observer_id,
            observer_addr,
            client,
            _network: network,
        }
    }
}

/// Proves ironbgpd dials a BGP session whose own TCP transport is IPv6 —
/// as opposed to [`Harness::new_v6`], which only carries IPv6 NLRI/next-hops
/// over what is still an IPv4-transport session with GoBGP.
///
/// A dedicated struct rather than widening the shared [`Harness`] — its
/// `peer`/`ironbgpd_ip` fields are `Ipv4Addr` and referenced by ~30
/// existing v4-transport tests, not worth destabilizing for this one
/// scenario. Mirrors the shape of [`GrIpv6ObserverHarness`].
pub struct Ipv6TransportHarness {
    _gobgpd: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub gobgpd_id: String,
    pub ironbgpd_id: String,
    /// GoBGP's routable (global-scope ULA) IPv6 address on the test network —
    /// this is `PeerConfig.address` in ironbgpd's config, and the address
    /// the real TCP SYN is sent to.
    pub peer_v6: Ipv6Addr,
    pub client: IronbgpClient,
    _network: DockerNetwork,
}

impl Ipv6TransportHarness {
    /// Stand up gobgpd and ironbgpd on an `--ipv6` Docker network, with
    /// ironbgpd's peer configured at GoBGP's global IPv6 address, and wait
    /// for the session to reach Established.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-v6-transport-test-{test_id}");
        // Use a per-test ULA prefix so parallel tests don't collide.
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::ULA);

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config
            .path()
            .to_str()
            .expect("gobgpd config path is valid UTF-8")
            .to_owned();

        let gobgpd = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-v6-transport-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd container");

        let gobgpd_container_id = gobgpd.id().to_owned();
        // The global (ULA) address, not the auto-configured fe80:: link-local
        // one — see container_network_ipv6's doc comment for why.
        let peer_v6 = container_network_ipv6(&gobgpd_container_id, &network_name);

        let ironbgpd_config = write_daemon_config_v6_transport(peer_v6, 65001);
        let ironbgpd_config_path = ironbgpd_config
            .path()
            .to_str()
            .expect("ironbgpd config path is valid UTF-8")
            .to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-v6-transport-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for Ipv6TransportHarness");

        wait_for_established(&mut client, peer_v6, Duration::from_secs(30))
            .await
            .expect("BGP session over IPv6 transport did not reach Established within 30 s");

        let ironbgpd_container_id = ironbgpd.id().to_owned();

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            gobgpd_id: gobgpd_container_id,
            ironbgpd_id: ironbgpd_container_id,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            peer_v6,
            client,
            _network: network,
        }
    }
}

/// Writes an ironbgpd config whose peer's `address` is an IPv6 literal and
/// `port` is deliberately unreachable (the mock dialer never listens on any
/// port), so ironbgpd's own outbound dial can never succeed. Used by
/// [`Ipv6AcceptHarness`] to force the accept path to be the only way the
/// session reaches Established.
fn write_daemon_config_v6_accept(peer: Ipv6Addr, remote_as: u32) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd v6-accept config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{peer}"
port           = 1
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd v6-accept config");
    f
}

/// Proves ironbgpd's BGP *listener* accepts a real inbound IPv6-sourced
/// connection and completes the handshake to Established — the mirror image
/// of [`Ipv6TransportHarness`], which proves the outbound dial path.
///
/// ironbgpd always actively dials every configured peer (there's no
/// "passive session" concept in `ironbgp-session`), so simply pointing
/// GoBGP at ironbgpd would race ironbgpd's own dial against GoBGP's —
/// nondeterministic about which side's TCP connection actually wins RFC 4271
/// §6.8 collision detection. This harness sidesteps that: ironbgpd's own
/// peer entry names the dialer's real address but a port nothing listens on
/// (see `write_daemon_config_v6_accept`), so ironbgpd's outbound dial
/// can never succeed — `mock_bgp_dialer` actively connects to ironbgpd's
/// *real* listening port instead, so the accept path is the only way
/// Established is ever reached.
///
/// Uses raw `docker run`/`docker rm` (not `testcontainers`) because both
/// containers need a *predictable* IPv6 address assigned before either
/// starts — ironbgpd's config must name the dialer's address, and the
/// dialer's argv must name ironbgpd's address, a mutual dependency plain
/// container-then-discover-IP can't satisfy. `docker run --ip6 <addr>` lets
/// both be chosen up front instead of discovered afterward.
pub struct Ipv6AcceptHarness {
    ironbgpd_id: String,
    dialer_id: String,
    _network: DockerNetwork,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// The dialer's static IPv6 address — `PeerConfig.address` in
    /// ironbgpd's config, and the address its inbound TCP connection
    /// arrives from.
    pub peer_v6: Ipv6Addr,
}

impl Ipv6AcceptHarness {
    /// Stand up ironbgpd and the mock dialer on an `--ipv6` Docker network
    /// with statically-assigned addresses, and wait for the session to reach
    /// Established via ironbgpd's accept path.
    ///
    /// # Panics
    ///
    /// Panics if `docker run` fails for either container, or if the session
    /// does not reach Established within 30 s.
    #[must_use]
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-v6-accept-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::ULA);

        let ironbgpd_addr = network.subnet().host_v6(0x10);
        let dialer_addr = network.subnet().host_v6(0x20);

        let ironbgpd_config = write_daemon_config_v6_accept(dialer_addr, 65099);
        let ironbgpd_config_path = ironbgpd_config
            .path()
            .to_str()
            .expect("ironbgpd config path is valid UTF-8")
            .to_owned();
        let ironbgpd_name = format!("ironbgpd-v6-accept-{test_id}");

        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--network",
                &network_name,
                "--ip6",
                &ironbgpd_addr.to_string(),
                "--name",
                &ironbgpd_name,
                "-p",
                &format!("{grpc_host_port}:{IRONBGPD_GRPC_PORT}"),
                "-v",
                &format!("{ironbgpd_config_path}:/etc/ironbgpd.toml"),
                IRONBGPD_IMAGE,
                "/etc/ironbgpd.toml",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .expect("docker run ironbgpd");
        assert!(status.success(), "docker run ironbgpd failed");

        let dialer_name = format!("mock-bgp-dialer-{test_id}");
        let dial_target = format!("[{ironbgpd_addr}]:{GOBGPD_BGP_PORT}");
        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--network",
                &network_name,
                "--ip6",
                &dialer_addr.to_string(),
                "--name",
                &dialer_name,
                MOCK_BGP_DIALER_IMAGE,
                &dial_target,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .expect("docker run mock_bgp_dialer");
        assert!(status.success(), "docker run mock_bgp_dialer failed");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for Ipv6AcceptHarness");

        wait_for_established(&mut client, dialer_addr, Duration::from_secs(30))
            .await
            .expect("BGP session over the accept path did not reach Established within 30 s");

        Self {
            ironbgpd_id: ironbgpd_name,
            dialer_id: dialer_name,
            _network: network,
            _ironbgpd_config: ironbgpd_config,
            client,
            peer_v6: dialer_addr,
        }
    }
}

impl Drop for Ipv6AcceptHarness {
    fn drop(&mut self) {
        for id in [&self.ironbgpd_id, &self.dialer_id] {
            Command::new("docker")
                .args(["rm", "-f", id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok();
        }
        // `self.network`'s own Drop impl runs after this method returns
        // (containers must be gone before the network can be removed).
    }
}

fn write_daemon_config_rr_nhs(
    client_ip: Ipv4Addr,
    non_client_ip: Ipv4Addr,
    grpc_port: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd rr nhs config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {grpc_port}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{client_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65002
import_default = "accept"
export_default = "accept"
is_rr_client   = true
next_hop_self  = true

[[peers]]
address        = "{non_client_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = 65002
import_default = "accept"
export_default = "accept"
next_hop_self  = true
"#
    )
    .expect("write ironbgpd rr nhs config");
    f
}

impl RrHarness {
    /// Same as [`RrHarness::new`] but with `next_hop_self = true` on both
    /// peers.  Use this when testing that ironbgpd rewrites NEXT_HOP to its
    /// own address before reflecting routes to iBGP peers.
    ///
    /// # Panics
    ///
    /// See the struct-level documentation.
    pub async fn new_with_next_hop_self() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-test-rr-nhs-{test_id}");
        let network = DockerNetwork::create(network_name.clone());

        let client_config = write_gobgp_ibgp_config("1.0.0.1");
        let client_config_path = client_config.path().to_str().unwrap().to_owned();

        let gobgpd_client = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-rr-nhs-client-{test_id}"))
            .with_mount(Mount::bind_mount(
                client_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-rr-nhs-client container");

        let client_id = gobgpd_client.id().to_owned();
        let client_addr = container_network_ip(&client_id, &network_name);

        let non_client_config = write_gobgp_ibgp_config("1.0.0.3");
        let non_client_config_path = non_client_config.path().to_str().unwrap().to_owned();

        let gobgpd_non_client = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-rr-nhs-non-client-{test_id}"))
            .with_mount(Mount::bind_mount(
                non_client_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd-rr-nhs-non-client container");

        let non_client_id = gobgpd_non_client.id().to_owned();
        let non_client_addr = container_network_ip(&non_client_id, &network_name);

        let daemon_config =
            write_daemon_config_rr_nhs(client_addr, non_client_addr, IRONBGPD_GRPC_PORT);
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-rr-nhs-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd rr-nhs container");

        let ironbgpd_id = ironbgpd.id().to_owned();
        let ironbgpd_addr = container_network_ip(&ironbgpd_id, &network_name);

        let mut management = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient");

        wait_for_established(&mut management, client_addr, Duration::from_secs(30))
            .await
            .expect("iBGP session with rr-nhs-client did not reach Established within 30 s");
        wait_for_established(&mut management, non_client_addr, Duration::from_secs(30))
            .await
            .expect("iBGP session with rr-nhs-non-client did not reach Established within 30 s");

        Self {
            _gobgpd_client: gobgpd_client,
            _gobgpd_non_client: gobgpd_non_client,
            _ironbgpd: ironbgpd,
            _client_config: client_config,
            _non_client_config: non_client_config,
            _daemon_config: daemon_config,
            client_id,
            non_client_id,
            client_peer: client_addr,
            non_client_peer: non_client_addr,
            ironbgpd_addr,
            client: management,
            _network: network,
        }
    }
}

// ── BirdHarness ──────────────────────────────────────────────────────────────

/// BIRD image built by `just e2e-images` from `e2e/Dockerfile.bird`.
pub const BIRD_IMAGE: &str = "ironbgp-bird-test";

/// Fixed container IPs for the BIRD harness, in the network's subnet
/// ([`SubnetPool::INTEROP`]). The host numbers are arbitrary.
#[must_use]
pub fn bird_ip(subnet: Subnet) -> String {
    subnet.host_str(10)
}

#[must_use]
pub fn bird_ironbgpd_ip(subnet: Subnet) -> String {
    subnet.host_str(20)
}

/// Writes the ironbgpd config for the BIRD interop harness.
///
/// Uses the standard `bgp_id = "10.0.0.2"` (the router ID, not the interface
/// address).  The eBGP NEXT_HOP is now set to the TCP session's local address
/// (the container's 172.31.50.0/24 interface IP) by `prepare_outbound`, so
/// BIRD's RFC 4271 §5.1.3 reachability check passes without conflating the
/// router ID with the NEXT_HOP.
fn write_daemon_config_bird(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    write_daemon_config_bird_with(peers, "")
}

/// [`write_daemon_config_bird`] with `daemon_settings` added to `[daemon]`.
fn write_daemon_config_bird_with(
    peers: &[(Ipv4Addr, u32)],
    daemon_settings: &str,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd bird config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
{daemon_settings}
"#
    )
    .expect("write ironbgpd bird config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd bird peer config");
    }
    f
}

/// Writes a BIRD config file.
///
/// - `routes`: prefixes BIRD announces to ironbgpd via a `protocol static`
///   (blackhole, exported with `next hop self`).  Pass `&[]` for session-only
///   tests.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_bird_config(routes: &[&str], ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp bird config");
    write!(
        f,
        r#"
log stderr all;

# Opaque router ID — does not need to match the container IP.
router id 1.0.0.1;

# Required for BIRD to discover its own interfaces and next-hops.
protocol device {{}}

protocol bgp ironbgpd {{
    description "ironbgpd peer";
    local as 65001;
    neighbor {ironbgpd_ip} as 65002;

    # passive: wait for ironbgpd to connect; do not dial out.
    # ironbgpd is configured to dial BIRD's IP, so only one side initiates.
    passive;

    ipv4 {{
        import all;
        export where source = RTS_STATIC;
        next hop self;
    }};
}}

protocol static {{
    ipv4;
"#
    )
    .expect("write bird config header");

    for route in routes {
        writeln!(f, "    route {route} blackhole;").expect("write bird static route");
    }

    writeln!(f, "}}").expect("write bird config footer");
    f
}

/// A BIRD config whose session to ironbgpd has an `ipv6` channel only, so
/// that its OPEN lists `<AFI=2, SAFI=1>` and not `<1, 1>`, and that traces the
/// session's packets: BIRD logs `Got UPDATE` and `Got END-OF-RIB` for each one
/// it receives.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_bird_config_ipv6_only(ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp bird config");
    write!(
        f,
        r"
log stderr all;
router id 1.0.0.1;
protocol device {{}}

protocol bgp ironbgpd {{
    local as 65001;
    neighbor {ironbgpd_ip} as 65002;
    passive;
    debug {{ states, events, packets }};

    ipv6 {{
        import all;
        export none;
    }};
}}
"
    )
    .expect("write bird config");
    f
}

/// Polls `birdc show route` inside `container_id` until `prefix` appears.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix appears.
pub async fn wait_for_bird_rib_entry(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for prefix {prefix} to appear in BIRD RIB"
            ));
        }
        // "show route protocol ironbgpd" lists all routes learned from the
        // ironbgpd BGP session — each token is a separate argv element since
        // there's no shell expansion in docker exec.
        let out = Command::new("docker")
            .args([
                "exec",
                container_id,
                "birdc",
                "show",
                "route",
                "protocol",
                "ironbgpd",
            ])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// Returns the NEXT_HOP (`via`) address for `prefix` in BIRD's RIB as seen by
/// the `ironbgpd` protocol, or `None` if the route is not present.
///
/// Runs `birdc show route all protocol ironbgpd` and parses the next-hop
/// line of the detailed attribute dump: `bgp_next_hop: <IP>` in BIRD 3,
/// `BGP.next_hop: <IP>` in BIRD 2 (both are accepted, so the image can be
/// built with either `BIRD_VERSION`).
/// This is the value BIRD stored from the UPDATE's NEXT_HOP attribute — exactly
/// what RFC 4271 §5.1.3 requires to be the session's local interface address.
#[must_use]
pub fn get_bird_next_hop(container_id: &str, prefix: &str) -> Option<std::net::Ipv4Addr> {
    let out = Command::new("docker")
        .args([
            "exec",
            container_id,
            "birdc",
            "show",
            "route",
            "all",
            "protocol",
            "ironbgpd",
        ])
        .output()
        .ok()?;

    let text = String::from_utf8_lossy(&out.stdout);

    // Only look at the lines of the target prefix's block. A block starts with
    // a route line (`203.0.114.0/24  unicast [ironbgpd ...]`) followed by
    // its attribute lines. Don't rely on indentation to find the block's end:
    // the attribute lines are not reliably indented across BIRD versions. A
    // block ends at the next route line, which (for IPv4) starts with a digit;
    // attribute lines start with a letter.
    let mut in_prefix = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(|c: char| c.is_ascii_digit()) {
            in_prefix = line.split_whitespace().next() == Some(prefix);
            continue;
        }
        if in_prefix {
            // `bgp_next_hop: 172.31.50.20` (BIRD 3) or `BGP.next_hop: ...` (BIRD 2)
            if let Some(rest) = line
                .strip_prefix("bgp_next_hop:")
                .or_else(|| line.strip_prefix("BGP.next_hop:"))
            {
                return rest.trim().parse().ok();
            }
        }
    }
    None
}

/// A fully-wired test environment: isolated Docker network + BIRD container +
/// `ironbgpd` container + connected [`IronbgpClient`], with the BGP
/// session already `Established`.
///
/// Both containers are assigned fixed IPs within a per-test subnet so
/// BIRD's config can name ironbgpd's IP before either container starts.
///
/// All resources (containers, network) are cleaned up when `BirdHarness` drops.
///
/// # Panics
///
/// [`BirdHarness::new`] panics if:
/// - Docker is not running.
/// - Either image has not been built (run `just e2e-images`).
/// - The BGP session does not reach `Established` within 30 seconds.
pub struct BirdHarness {
    // Containers must drop before the network (declaration order = drop order).
    _bird: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _bird_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the BIRD container — pass to [`wait_for_bird_rib_entry`].
    pub bird_id: String,
    /// The BIRD container's IP on the shared network.
    pub bird_ip: Ipv4Addr,
    /// The ironbgpd container's IP on the shared network.
    /// This is the eBGP session-local address and therefore the NEXT_HOP
    /// ironbgpd advertises to BIRD (RFC 4271 §5.1.3).
    pub ironbgpd_ip: Ipv4Addr,
    _network: DockerNetwork,
}

impl BirdHarness {
    /// Stand up the environment with no pre-announced static routes.
    ///
    /// Use this for session-lifecycle tests that only need the handshake.
    pub async fn new() -> Self {
        Self::with_routes(&[]).await
    }

    /// Stand up the environment with BIRD pre-announcing `routes` to ironbgpd.
    ///
    /// Each entry in `routes` is a CIDR prefix (e.g. `"10.100.0.0/24"`) that
    /// BIRD installs as a static blackhole route and exports to ironbgpd via
    /// `next hop self`.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, either image is missing (run `just
    /// e2e-images`), or the BGP session does not reach `Established` within 30 s.
    pub async fn with_routes(routes: &[&str]) -> Self {
        Self::with_bird_config(
            |ironbgp_ip| write_bird_config(routes, ironbgp_ip),
            write_daemon_config_bird,
        )
        .await
    }

    /// Stand up the environment with BIRD's session to ironbgpd carrying an
    /// `ipv6` channel only: its OPEN lists the Multiprotocol capability for
    /// `<AFI=2, SAFI=1>` and not `<1, 1>` (issue #426). BIRD traces the
    /// session's packets (`debug { packets }`), so its log records each UPDATE
    /// and End-of-RIB it receives; ironbgpd has `local_ipv6` set, so it can
    /// send IPv6 routes over the IPv4 session.
    ///
    /// # Panics
    ///
    /// As [`with_routes`](Self::with_routes).
    pub async fn ipv6_only_channel() -> Self {
        Self::with_bird_config(write_bird_config_ipv6_only, |peers| {
            write_daemon_config_bird_with(peers, r#"local_ipv6 = "2001:db8:426::2""#)
        })
        .await
    }

    async fn with_bird_config(
        bird_config: impl FnOnce(&str) -> NamedTempFile,
        daemon_config: impl FnOnce(&[(Ipv4Addr, u32)]) -> NamedTempFile,
    ) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-bird-test-{test_id}");

        // Per-test IPs derived from test_id so concurrent tests get
        // non-overlapping subnets (Docker rejects duplicate subnets).
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::INTEROP);
        let bird_ip_str = bird_ip(network.subnet());
        let ironbgp_ip_str = bird_ironbgpd_ip(network.subnet());

        // Write BIRD config — ironbgpd's IP is known (fixed) before either
        // container starts, so we can set `neighbor <ironbgp_ip>` now.
        let bird_config = bird_config(&ironbgp_ip_str);
        let bird_config_path = bird_config.path().to_str().unwrap().to_owned();

        // Start BIRD with its fixed IP and the config mounted.
        let bird = docker_start(
            &format!("bird-{test_id}"),
            BIRD_IMAGE,
            &network_name,
            Some(&bird_ip_str),
            false,
            &bird_config_path,
            "/etc/bird/bird.conf",
            None,
            None,
        );

        // Wait for BIRD's healthcheck (control socket live, `birdc show status` OK).
        wait_container_healthy(&bird.0, Duration::from_secs(30));

        // Write ironbgpd config referencing BIRD's per-test IP.
        // bgp_id = ironbgp_ip so the eBGP NEXT_HOP is directly reachable from BIRD.
        let ironbgpd_config = daemon_config(&[(bird_ip_str.parse().unwrap(), 65001)]);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        // Start ironbgpd with its fixed IP, mapping gRPC to the host.
        let ironbgpd = docker_start(
            &format!("ironbgpd-bird-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for BirdHarness");

        let bird_ip: Ipv4Addr = bird_ip_str.parse().unwrap();
        wait_for_established(&mut client, bird_ip, Duration::from_secs(30))
            .await
            .expect("BGP session with BIRD did not reach Established within 30 s");

        let container_id = bird.0.clone();
        BirdHarness {
            _bird: bird,
            _ironbgpd: ironbgpd,
            _bird_config: bird_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            bird_id: container_id,
            bird_ip,
            ironbgpd_ip: ironbgp_ip_str.parse().unwrap(),
            _network: network,
        }
    }
}

// ── FrrHarness ────────────────────────────────────────────────────────────────

/// FRRouting image built by `just e2e-images` from `e2e/Dockerfile.frr`.
pub const FRR_IMAGE: &str = "ironbgp-frr-test";

/// Fixed container IPs for the FRR harnesses, in the network's subnet
/// ([`SubnetPool::INTEROP`]).
#[must_use]
pub fn frr_peer_ip(subnet: Subnet) -> String {
    subnet.host_str(10)
}

#[must_use]
pub fn frr_ironbgpd_ip(subnet: Subnet) -> String {
    subnet.host_str(20)
}

/// Writes a minimal FRR bgpd config with Graceful Restart enabled.
///
/// Identical to [`write_frr_config`] but adds `neighbor X graceful-restart` so
/// that FRR actively parses and exposes the peer's GR capability state, including
/// the Restart State (R) bit, via `show bgp neighbors`.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_frr_config_gr(ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp frr GR config");
    write!(
        f,
        "
frr defaults traditional

router bgp 65001
 bgp router-id 1.0.0.1
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor {ironbgpd_ip} remote-as 65002
 neighbor {ironbgpd_ip} passive
 neighbor {ironbgpd_ip} graceful-restart
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
  neighbor {ironbgpd_ip} next-hop-self
 exit-address-family
exit
"
    )
    .expect("write frr GR config");
    f
}

/// Writes a minimal FRR bgpd config.
///
/// `routes`: prefixes FRR announces to ironbgpd via `network` statements.
/// Pass `&[]` for session-only tests.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_frr_config(routes: &[&str], ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp frr config");
    write!(
        f,
        "
frr defaults traditional

router bgp 65001
 bgp router-id 1.0.0.1
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor {ironbgpd_ip} remote-as 65002
 neighbor {ironbgpd_ip} passive
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
  neighbor {ironbgpd_ip} next-hop-self
"
    )
    .expect("write frr config header");

    for route in routes {
        writeln!(f, "  network {route}").expect("write frr network statement");
    }

    writeln!(f, " exit-address-family\nexit").expect("write frr config footer");
    f
}

/// Polls `vtysh -c "show bgp ipv4 unicast <prefix>"` until `prefix` appears.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix appears.
pub async fn wait_for_frr_rib_entry(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for prefix {prefix} to appear in FRR RIB"
            ));
        }
        let output = Command::new("docker")
            .args([
                "exec",
                container_id,
                "vtysh",
                "-c",
                &format!("show bgp ipv4 unicast {prefix}"),
            ])
            .output();
        if let Ok(o) = output {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if o.status.success() && stdout.contains(prefix) && !stdout.contains("not found") {
                return Ok(());
            }
        }
    }
}

/// Polls `vtysh -c "show bgp ipv4 unicast <prefix>"` until `prefix` is
/// absent (withdrawn) — FRR renders an absent prefix as `% Network not in
/// table` (or similar "not found" phrasing) rather than an empty success
/// output, so this checks for that phrasing rather than the raw prefix
/// string being absent (which could also be true on a transient CLI error).
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the prefix is
/// withdrawn.
pub async fn wait_for_frr_rib_withdrawn(
    container_id: &str,
    prefix: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for prefix {prefix} to be withdrawn from FRR RIB"
            ));
        }
        let output = Command::new("docker")
            .args([
                "exec",
                container_id,
                "vtysh",
                "-c",
                &format!("show bgp ipv4 unicast {prefix}"),
            ])
            .output();
        if let Ok(o) = output {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if !o.status.success() || stdout.contains("not found") || !stdout.contains(prefix) {
                return Ok(());
            }
        }
    }
}

/// Polls `vtysh -c "show bgp neighbors <peer_ip> json"` until
/// `gracefulRestartInfo.rBit` matches `expected`.
///
/// FRR updates this field asynchronously after receiving ironbgpd's OPEN,
/// independent of when ironbgpd itself reports the session `Established` —
/// so a single point-in-time check can race FRR's own internal state update.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before `rBit` reaches `expected`.
pub async fn wait_for_frr_gr_rbit(
    container_id: &str,
    peer_ip: &str,
    expected: bool,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_json = String::new();
    loop {
        let output = Command::new("docker")
            .args([
                "exec",
                container_id,
                "vtysh",
                "-c",
                &format!("show bgp neighbors {peer_ip} json"),
            ])
            .output();
        if let Ok(o) = output {
            let json = String::from_utf8_lossy(&o.stdout).into_owned();
            let has_rbit = json.contains(r#""rBit": true"#) || json.contains(r#""rBit":true"#);
            if has_rbit == expected {
                return Ok(());
            }
            last_json = json;
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for FRR rBit={expected} for peer {peer_ip};\n\
                 last gracefulRestartInfo from FRR:\n{last_json}"
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Extracts the NEXT_HOP FRR stores for `prefix` from `vtysh show bgp` output.
///
/// Returns `None` if the prefix is absent or the next-hop line cannot be parsed.
#[must_use]
pub fn get_frr_next_hop(container_id: &str, prefix: &str) -> Option<std::net::Ipv4Addr> {
    let output = Command::new("docker")
        .args([
            "exec",
            container_id,
            "vtysh",
            "-c",
            &format!("show bgp ipv4 unicast {prefix}"),
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // FRR's "show bgp ipv4 unicast <prefix>" output contains a line like:
    //   "    172.31.128.20 from 172.31.128.20 (10.0.0.2)"
    // The first token on the indented peer-path line is the NEXT_HOP.
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains(" from ") && !trimmed.starts_with("BGP") {
            let ip_str = trimmed.split_whitespace().next()?;
            if let Ok(addr) = ip_str.parse::<std::net::Ipv4Addr>() {
                // Skip 0.0.0.0 (locally originated routes have no real nexthop)
                if !addr.is_unspecified() {
                    return Some(addr);
                }
            }
        }
    }
    None
}

fn write_daemon_config_frr(peers: &[(Ipv4Addr, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd frr config");
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
"#
    )
    .expect("write ironbgpd frr config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd frr peer config");
    }
    f
}

/// Writes an FRR bgpd config with RFC 8538 N-bit (`graceful-restart notification`).
///
/// `routes`: prefixes FRR announces to ironbgpd via `network` statements.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_frr_config_gr_notification(
    routes: &[&str],
    ironbgpd_ip: &str,
    restart_secs: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp frr RFC8538 config");
    write!(
        f,
        "
frr defaults traditional

router bgp 65001
 bgp router-id 1.0.0.1
 no bgp ebgp-requires-policy
 no bgp network import-check
 bgp graceful-restart restart-time {restart_secs}
 neighbor {ironbgpd_ip} remote-as 65002
 neighbor {ironbgpd_ip} passive
 neighbor {ironbgpd_ip} graceful-restart
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
  neighbor {ironbgpd_ip} next-hop-self
"
    )
    .expect("write frr RFC8538 config header");

    for route in routes {
        writeln!(f, "  network {route}").expect("write frr network statement");
    }

    writeln!(f, " exit-address-family\nexit").expect("write frr config footer");
    f
}

/// Ironbgpd config with `graceful_restart_time` for FRR RFC 8538 tests.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_frr_gr_notification(
    peers: &[(Ipv4Addr, u32)],
    restart_time: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd FRR RFC8538 config");
    write!(
        f,
        r#"
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
hold_time             = 9
grpc_port             = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
graceful_restart_time = {restart_time}
"#
    )
    .expect("write ironbgpd FRR RFC8538 config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd FRR RFC8538 peer config");
    }
    f
}

fn write_daemon_config_frr_gr_restarting(
    peers: &[(Ipv4Addr, u32)],
    restart_time: u16,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd frr GR restarting config");
    write!(
        f,
        r#"
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
hold_time             = 9
grpc_port             = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
graceful_restart_time = {restart_time}
restarting            = true
"#
    )
    .expect("write ironbgpd frr GR restarting config header");

    for (ip, remote_as) in peers {
        write!(
            f,
            r#"
[[peers]]
address        = "{ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {remote_as}
import_default = "accept"
export_default = "accept"
"#
        )
        .expect("write ironbgpd frr GR restarting peer config");
    }
    f
}

/// A fully-wired test environment: isolated Docker network + FRR container +
/// `ironbgpd` container + connected [`IronbgpClient`], with the BGP
/// session already `Established`.
///
/// All resources (containers, network) are cleaned up when `FrrHarness` drops.
pub struct FrrHarness {
    // Containers must drop before the network (declaration order = drop order).
    _frr: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _frr_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the FRR container — pass to [`wait_for_frr_rib_entry`].
    pub frr_id: String,
    /// Container ID of the ironbgpd container.
    pub ironbgpd_id: String,
    /// The FRR container's IP on the shared network.
    pub frr_ip: Ipv4Addr,
    /// The ironbgpd container's IP on the shared network.
    pub ironbgpd_ip: Ipv4Addr,
    _network: DockerNetwork,
}

impl FrrHarness {
    /// Stand up the environment with no pre-announced routes.
    pub async fn new() -> Self {
        Self::with_routes(&[]).await
    }

    /// Both FRR and ironbgpd configured with N-bit and `restart_time` for
    /// RFC 8538 notification-mode testing.
    ///
    /// FRR 10.7.1 advertises the N bit by default once graceful restart is
    /// on (it rejects `neighbor X graceful-restart-notification` as an
    /// unknown command, so the config no longer carries it).
    /// ironbgpd uses `graceful_restart_time = restart_secs` (sets N-bit too).
    ///
    /// # Panics
    ///
    /// Panics if any Docker or network setup step fails.
    pub async fn new_rfc8538_gr(routes: &'static [&'static str], restart_secs: u16) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-frr-rfc8538-{test_id}");

        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::INTEROP);
        let frr_ip_str = frr_peer_ip(network.subnet());
        let ironbgp_ip_str = frr_ironbgpd_ip(network.subnet());

        let frr_config = write_frr_config_gr_notification(routes, &ironbgp_ip_str, restart_secs);
        let frr_config_path = frr_config.path().to_str().unwrap().to_owned();

        let frr = docker_start_with_caps(
            &format!("frr-rfc8538-{test_id}"),
            FRR_IMAGE,
            &network_name,
            Some(&frr_ip_str),
            true,
            true,
            &frr_config_path,
            "/etc/frr/frr.conf",
            None,
            None,
        );

        wait_container_healthy(&frr.0, Duration::from_secs(60));

        let ironbgpd_config = {
            let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
            write_daemon_config_frr_gr_notification(&[(frr_ip, 65001)], restart_secs)
        };
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start(
            &format!("ironbgpd-frr-rfc8538-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for FrrHarness::new_rfc8538_gr");

        let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
        wait_for_established(&mut client, frr_ip, Duration::from_secs(30))
            .await
            .expect("BGP session with FRR (RFC 8538) did not reach Established within 30 s");

        let frr_container_id = frr.0.clone();
        let ironbgp_container_id = ironbgpd.0.clone();
        FrrHarness {
            _frr: frr,
            _ironbgpd: ironbgpd,
            _frr_config: frr_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            frr_id: frr_container_id,
            ironbgpd_id: ironbgp_container_id,
            frr_ip,
            ironbgpd_ip: ironbgp_ip_str.parse().unwrap(),
            _network: network,
        }
    }

    /// Stand up ironbgpd with `graceful_restart_time` set and `restarting = true`,
    /// against an FRR peer configured with `neighbor X graceful-restart`.
    ///
    /// FRR will actively parse ironbgpd's GracefulRestart capability (including the
    /// Restart State R-bit) and expose it via `show bgp neighbors <addr>`.
    /// Use this harness to verify the R-bit reaches FRR correctly.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, the images are missing, or the session does
    /// not reach `Established` within 30 s.
    pub async fn new_gr_restarting(restart_secs: u16) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-frr-gr-test-{test_id}");

        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::INTEROP);
        let frr_ip_str = frr_peer_ip(network.subnet());
        let ironbgp_ip_str = frr_ironbgpd_ip(network.subnet());

        let frr_config = write_frr_config_gr(&ironbgp_ip_str);
        let frr_config_path = frr_config.path().to_str().unwrap().to_owned();

        let frr = docker_start_with_caps(
            &format!("frr-gr-{test_id}"),
            FRR_IMAGE,
            &network_name,
            Some(&frr_ip_str),
            true,
            true,
            &frr_config_path,
            "/etc/frr/frr.conf",
            None,
            None,
        );

        wait_container_healthy(&frr.0, Duration::from_secs(60));

        let ironbgpd_config = {
            let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
            write_daemon_config_frr_gr_restarting(&[(frr_ip, 65001)], restart_secs)
        };
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start(
            &format!("ironbgpd-frr-gr-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for FrrHarness::new_gr_restarting");

        let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
        wait_for_established(&mut client, frr_ip, Duration::from_secs(30))
            .await
            .expect("BGP session with FRR (GR restarting) did not reach Established within 30 s");

        let frr_container_id = frr.0.clone();
        let ironbgp_container_id = ironbgpd.0.clone();
        FrrHarness {
            _frr: frr,
            _ironbgpd: ironbgpd,
            _frr_config: frr_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            frr_id: frr_container_id,
            ironbgpd_id: ironbgp_container_id,
            frr_ip,
            ironbgpd_ip: ironbgp_ip_str.parse().unwrap(),
            _network: network,
        }
    }

    /// Stand up the environment with FRR pre-announcing `routes` to ironbgpd.
    ///
    /// Each entry in `routes` is a CIDR prefix (e.g. `"10.100.0.0/24"`) that
    /// FRR announces via a `network` statement in its bgpd config.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running, the FRR image is missing (run `just
    /// e2e-images`), or the BGP session does not reach `Established` within 30 s.
    pub async fn with_routes(routes: &[&str]) -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-frr-test-{test_id}");

        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::INTEROP);
        let frr_ip_str = frr_peer_ip(network.subnet());
        let ironbgp_ip_str = frr_ironbgpd_ip(network.subnet());

        let frr_config = write_frr_config(routes, &ironbgp_ip_str);
        let frr_config_path = frr_config.path().to_str().unwrap().to_owned();

        let frr = docker_start_with_caps(
            &format!("frr-{test_id}"),
            FRR_IMAGE,
            &network_name,
            Some(&frr_ip_str),
            true, // NET_ADMIN for BGP socket binding
            true, // privileged: bgpd requires CAP_SYS_ADMIN for netlink
            &frr_config_path,
            "/etc/frr/frr.conf",
            None,
            None,
        );

        wait_container_healthy(&frr.0, Duration::from_secs(60));

        let ironbgpd_config = write_daemon_config_frr(&[(frr_ip_str.parse().unwrap(), 65001)]);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start(
            &format!("ironbgpd-frr-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for FrrHarness");

        let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
        wait_for_established(&mut client, frr_ip, Duration::from_secs(30))
            .await
            .expect("BGP session with FRR did not reach Established within 30 s");

        let frr_container_id = frr.0.clone();
        let ironbgp_container_id = ironbgpd.0.clone();
        FrrHarness {
            _frr: frr,
            _ironbgpd: ironbgpd,
            _frr_config: frr_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            frr_id: frr_container_id,
            ironbgpd_id: ironbgp_container_id,
            frr_ip,
            ironbgpd_ip: ironbgp_ip_str.parse().unwrap(),
            _network: network,
        }
    }
}

// ── ConfederationHarness (RFC 5065 real interop) ───────────────────────────────

/// Fixed container IPs for the confederation harness, in the network's
/// subnet ([`SubnetPool::CONFEDERATION`]).
#[must_use]
pub fn confederation_frr_ip(subnet: Subnet) -> String {
    subnet.host_str(10)
}

#[must_use]
pub fn confederation_ironbgpd_ip(subnet: Subnet) -> String {
    subnet.host_str(20)
}

#[must_use]
pub fn confederation_external_ip(subnet: Subnet) -> String {
    subnet.host_str(30)
}

/// AS Confederation Identifier (the "public" AS advertised to genuinely
/// external peers) used throughout [`ConfederationHarness`].
pub const CONFEDERATION_ID: u32 = 64512;
/// ironbgpd's private Member-AS Number within the confederation.
pub const CONFEDERATION_IRONBGPD_MEMBER_AS: u32 = 65001;
/// FRR's private Member-AS Number — a fellow confederation Member-AS.
pub const CONFEDERATION_FRR_MEMBER_AS: u32 = 65002;
/// The genuinely external GoBGP peer's AS — outside the confederation
/// entirely, deliberately chosen far from the Member-AS numbers above so a
/// stray unstripped Member-AS/Member-AS-adjacent number in AS_PATH is easy
/// to tell apart from a legitimate ASN in this topology.
pub const CONFEDERATION_EXTERNAL_AS: u32 = 65099;
/// Prefix FRR originates (via a `network` statement) toward ironbgpd.
pub const CONFEDERATION_FRR_ROUTE: &str = "10.150.0.0/24";
/// Prefix the external GoBGP peer originates (via `gobgp global rib add`)
/// toward ironbgpd.
pub const CONFEDERATION_EXTERNAL_ROUTE: &str = "10.160.0.0/24";
/// Prefix the external GoBGP peer originates carrying an explicit MED —
/// used to prove MED is not stripped when relayed to a fellow `ConfedMember`
/// peer (RFC 5065 §5.2), unlike the `External` case.
pub const CONFEDERATION_EXTERNAL_MED_ROUTE: &str = "10.161.0.0/24";
/// Prefix the external GoBGP peer originates carrying the well-known
/// `NO_EXPORT_SUBCONFED` community — used to prove it suppresses
/// advertisement to a fellow `ConfedMember` peer, unlike plain `NO_EXPORT`
/// (RFC 1997).
pub const CONFEDERATION_EXTERNAL_NO_EXPORT_SUBCONFED_ROUTE: &str = "10.162.0.0/24";

/// Writes an FRR bgpd config for a fellow confederation Member-AS.
///
/// `bgp confederation identifier` + `bgp confederation peers` make FRR treat
/// `ironbgpd_ip` as a fellow Member-AS peer: FRR wraps its own outbound
/// AS_PATH in `AS_CONFED_SEQUENCE` toward it and accepts a leading
/// `AS_CONFED_SEQUENCE` from it, exactly the RFC 5065 §4.1 behavior this
/// harness exists to prove ironbgpd also implements correctly.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_frr_config_confederation(ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp frr confederation config");
    write!(
        f,
        "
frr defaults traditional

router bgp {CONFEDERATION_FRR_MEMBER_AS}
 bgp router-id 1.0.0.1
 bgp confederation identifier {CONFEDERATION_ID}
 bgp confederation peers {CONFEDERATION_IRONBGPD_MEMBER_AS}
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor {ironbgpd_ip} remote-as {CONFEDERATION_IRONBGPD_MEMBER_AS}
 neighbor {ironbgpd_ip} passive
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
  neighbor {ironbgpd_ip} next-hop-self
  network {CONFEDERATION_FRR_ROUTE}
 exit-address-family
exit
"
    )
    .expect("write frr confederation config");
    f
}

/// Writes a GoBGP config for the genuinely-external peer in
/// [`ConfederationHarness`].
///
/// Unlike every other GoBGP config in this file, `peer-as` here is
/// [`CONFEDERATION_ID`] — the confederation's public AS — not ironbgpd's
/// own AS number. RFC 5065 §4: "A member of a BGP confederation MUST use its
/// AS Confederation Identifier in all transactions with peers that are not
/// members of its confederation... this number is used in OPEN messages."
/// If ironbgpd regressed and advertised its private Member-AS Number to
/// this peer instead, GoBGP would reject the session outright (Bad Peer AS)
/// and it would never reach Established — this config is itself part of the
/// interop proof, not just a passive observer.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_gobgp_config_confederation_external() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp gobgp confederation-external config");
    write!(
        f,
        r#"
[global.config]
  as        = {CONFEDERATION_EXTERNAL_AS}
  router-id = "1.0.0.3"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "ironbgp-peers"
    peer-as         = {CONFEDERATION_ID}
  [peer-groups.timers.config]
    hold-time          = 9
    keepalive-interval = 3
  [peer-groups.transport.config]
    passive-mode = true

  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix     = "0.0.0.0/0"
    peer-group = "ironbgp-peers"
"#
    )
    .expect("write gobgp confederation-external config");
    f
}

/// Writes an ironbgpd config for [`ConfederationHarness`]: Member-AS
/// [`CONFEDERATION_IRONBGPD_MEMBER_AS`], confederation identifier
/// [`CONFEDERATION_ID`], a `confederation_member = true` peer (FRR) and a
/// plain eBGP peer (the external GoBGP).
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_confederation(frr_ip: Ipv4Addr, external_ip: Ipv4Addr) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd confederation config");
    write!(
        f,
        r#"
[daemon]
local_as         = {CONFEDERATION_IRONBGPD_MEMBER_AS}
bgp_id           = "10.0.0.2"
hold_time        = 9
grpc_port        = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
confederation_id = {CONFEDERATION_ID}

[[peers]]
address              = "{frr_ip}"
port                 = {GOBGPD_BGP_PORT}
remote_as            = {CONFEDERATION_FRR_MEMBER_AS}
confederation_member = true
import_default       = "accept"
export_default       = "accept"

[[peers]]
address        = "{external_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {CONFEDERATION_EXTERNAL_AS}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd confederation config");
    f
}

/// Runs `gobgp global rib` inside `container_id` and returns the raw stdout,
/// for AS_PATH assertions that `wait_for_gobgp_rib_entry` (existence-only)
/// can't express.
///
/// # Panics
///
/// Panics if `docker exec` itself fails to run (not if the command inside
/// exits non-zero — an empty/partial RIB is a normal polling state).
#[must_use]
pub fn gobgp_rib_text(container_id: &str) -> String {
    let out = Command::new("docker")
        .args(["exec", container_id, "gobgp", "global", "rib"])
        .output()
        .expect("docker exec gobgp global rib");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Runs `vtysh -c "show bgp ipv4 unicast <prefix>"` inside `container_id` and
/// returns the raw stdout, for AS_PATH assertions that
/// `wait_for_frr_rib_entry` (existence-only) can't express.
///
/// # Panics
///
/// Panics if `docker exec` itself fails to run.
#[must_use]
pub fn frr_show_route_text(container_id: &str, prefix: &str) -> String {
    let out = Command::new("docker")
        .args([
            "exec",
            container_id,
            "vtysh",
            "-c",
            &format!("show bgp ipv4 unicast {prefix}"),
        ])
        .output()
        .expect("docker exec vtysh show bgp");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Real interop harness for RFC 5065 (BGP Confederations): ironbgpd acts
/// as an actual confederation Member-AS, not just a pass-through relay.
///
/// Three containers: ironbgpd (Member-AS
/// [`CONFEDERATION_IRONBGPD_MEMBER_AS`], confederation identifier
/// [`CONFEDERATION_ID`]), FRR (Member-AS [`CONFEDERATION_FRR_MEMBER_AS`],
/// configured as a fellow confederation member via FRR's own `bgp
/// confederation identifier`/`bgp confederation peers` directives — FRR is
/// the confederation-aware peer needed here; a plain eBGP speaker would
/// originate routes with an ordinary `AS_SEQUENCE` rather than the
/// `AS_CONFED_SEQUENCE` RFC 5065 §5 requires from a fellow Member-AS peer),
/// and a genuinely external GoBGP peer (AS [`CONFEDERATION_EXTERNAL_AS`],
/// configured to expect [`CONFEDERATION_ID`] in ironbgpd's OPEN — see
/// [`write_gobgp_config_confederation_external`]'s doc comment for why that
/// alone is part of the interop proof).
pub struct ConfederationHarness {
    // Containers must drop before the network (declaration order = drop order).
    _frr: ContainerGuard,
    _external: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _frr_config: NamedTempFile,
    _external_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the FRR (fellow Member-AS) container.
    pub frr_id: String,
    /// Container ID of the genuinely-external GoBGP container.
    pub external_id: String,
    /// Container ID of the ironbgpd container.
    pub ironbgpd_id: String,
    /// IP of the FRR container as seen by ironbgpd.
    pub frr_ip: Ipv4Addr,
    /// IP of the external GoBGP container as seen by ironbgpd.
    pub external_ip: Ipv4Addr,
    _network: DockerNetwork,
}

impl ConfederationHarness {
    /// Starts all three containers, announces
    /// [`CONFEDERATION_EXTERNAL_ROUTE`] from the external GoBGP peer, and
    /// waits for both BGP sessions to reach `Established`.
    ///
    /// FRR announces [`CONFEDERATION_FRR_ROUTE`] itself via a `network`
    /// statement in its own config — no post-startup action needed for that
    /// side.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or either session doesn't
    /// reach `Established` within 30s.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-confederation-test-{test_id}");

        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::CONFEDERATION);
        let frr_ip_str = confederation_frr_ip(network.subnet());
        let ironbgp_ip_str = confederation_ironbgpd_ip(network.subnet());
        let external_ip_str = confederation_external_ip(network.subnet());

        // ── FRR (fellow Member-AS) ────────────────────────────────────────
        let frr_config = write_frr_config_confederation(&ironbgp_ip_str);
        let frr_config_path = frr_config.path().to_str().unwrap().to_owned();

        let frr = docker_start_with_caps(
            &format!("frr-confederation-{test_id}"),
            FRR_IMAGE,
            &network_name,
            Some(&frr_ip_str),
            true,
            true,
            &frr_config_path,
            "/etc/frr/frr.conf",
            None,
            None,
        );
        wait_container_healthy(&frr.0, Duration::from_secs(60));

        // ── External GoBGP peer ────────────────────────────────────────────
        let external_config = write_gobgp_config_confederation_external();
        let external_config_path = external_config.path().to_str().unwrap().to_owned();

        let external = docker_start(
            &format!("gobgp-confederation-external-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            Some(&external_ip_str),
            false,
            &external_config_path,
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );
        wait_container_healthy(&external.0, Duration::from_secs(30));

        // ── ironbgpd ──────────────────────────────────────────────────
        let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
        let external_ip: Ipv4Addr = external_ip_str.parse().unwrap();
        let ironbgpd_config = write_daemon_config_confederation(frr_ip, external_ip);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = docker_start(
            &format!("ironbgpd-confederation-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            &ironbgpd_config_path,
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for ConfederationHarness");

        wait_for_established(&mut client, frr_ip, Duration::from_secs(30))
            .await
            .expect("BGP session with FRR (confederation Member-AS) did not reach Established within 30 s");
        wait_for_established(&mut client, external_ip, Duration::from_secs(30))
            .await
            .expect(
                "BGP session with the external GoBGP peer did not reach Established within 30 s \
                 (if ironbgpd's OPEN sent the private Member-AS instead of the confederation \
                 ID, GoBGP would reject it as Bad Peer AS and this session would never establish)",
            );

        let external_container = external.0.clone();
        // Announce the external peer's route now that its session is up.
        confederation_gobgp_announce_external(&external_container, external_ip);

        let frr_container = frr.0.clone();
        let ironbgpd_container = ironbgpd.0.clone();
        ConfederationHarness {
            _frr: frr,
            _external: external,
            _ironbgpd: ironbgpd,
            _frr_config: frr_config,
            _external_config: external_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            frr_id: frr_container,
            external_id: external_container,
            ironbgpd_id: ironbgpd_container,
            frr_ip,
            external_ip,
            _network: network,
        }
    }

    /// Withdraws [`CONFEDERATION_EXTERNAL_ROUTE`] from the external GoBGP
    /// peer — used by the withdrawal-relay test to prove a withdrawal
    /// crosses the confederation boundary the same way the original
    /// announcement did, not just that announcements do.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn external_withdraw(&self) {
        let status = Command::new("docker")
            .args(["exec", &self.external_id])
            .args([
                "gobgp",
                "global",
                "rib",
                "del",
                CONFEDERATION_EXTERNAL_ROUTE,
            ])
            .status()
            .expect("docker exec gobgp external withdraw");
        assert!(
            status.success(),
            "gobgp external withdraw {CONFEDERATION_EXTERNAL_ROUTE} failed: {status}"
        );
    }

    /// Announces [`CONFEDERATION_EXTERNAL_MED_ROUTE`] from the external
    /// GoBGP peer with an explicit MED value — used to prove ironbgpd
    /// does not strip MED when relaying to a fellow `ConfedMember` peer
    /// (RFC 5065 §5.2), unlike the `External` case.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn external_announce_with_med(&self, med: u32) {
        let status = Command::new("docker")
            .args(["exec", &self.external_id])
            .args([
                "gobgp",
                "global",
                "rib",
                "add",
                CONFEDERATION_EXTERNAL_MED_ROUTE,
                "nexthop",
                &self.external_ip.to_string(),
                "origin",
                "igp",
                "med",
                &med.to_string(),
            ])
            .status()
            .expect("docker exec gobgp external announce with MED");
        assert!(
            status.success(),
            "gobgp external announce {CONFEDERATION_EXTERNAL_MED_ROUTE} with med {med} failed: {status}"
        );
    }

    /// Announces [`CONFEDERATION_EXTERNAL_NO_EXPORT_SUBCONFED_ROUTE`] from
    /// the external GoBGP peer carrying the well-known `NO_EXPORT_SUBCONFED`
    /// community — used to prove it suppresses advertisement to a fellow
    /// `ConfedMember` peer, unlike plain `NO_EXPORT` (RFC 1997).
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn external_announce_no_export_subconfed(&self) {
        let status = Command::new("docker")
            .args(["exec", &self.external_id])
            .args([
                "gobgp",
                "global",
                "rib",
                "add",
                CONFEDERATION_EXTERNAL_NO_EXPORT_SUBCONFED_ROUTE,
                "nexthop",
                &self.external_ip.to_string(),
                "origin",
                "igp",
                "community",
                "no-export-subconfed",
            ])
            .status()
            .expect("docker exec gobgp external announce with NO_EXPORT_SUBCONFED");
        assert!(
            status.success(),
            "gobgp external announce {CONFEDERATION_EXTERNAL_NO_EXPORT_SUBCONFED_ROUTE} with \
             NO_EXPORT_SUBCONFED failed: {status}"
        );
    }
}

/// Runs `gobgp global rib add <CONFEDERATION_EXTERNAL_ROUTE> nexthop
/// <nexthop> origin igp` inside `container_id` — split out of
/// [`ConfederationHarness::new`] to keep that function under clippy's
/// line-count lint.
///
/// # Panics
///
/// Panics if `docker exec` fails or the command exits non-zero.
fn confederation_gobgp_announce_external(container_id: &str, nexthop: Ipv4Addr) {
    let status = Command::new("docker")
        .args(["exec", container_id])
        .args([
            "gobgp",
            "global",
            "rib",
            "add",
            CONFEDERATION_EXTERNAL_ROUTE,
            "nexthop",
            &nexthop.to_string(),
            "origin",
            "igp",
        ])
        .status()
        .expect("docker exec gobgp announce");
    assert!(
        status.success(),
        "gobgp announce {CONFEDERATION_EXTERNAL_ROUTE} failed: {status}"
    );
}

// ── ConfederationRoleHarness (RFC 9234 OTC across RFC 5065, real interop) ──────

/// The FRR peer outside the confederation in [`ConfederationRoleHarness`],
/// lateral (RFC 9234 Peer Role) to the confederation.
pub const CONFEDERATION_FRR_EXTERNAL_AS: u32 = 65098;

/// Fixed IP of the external FRR peer in [`ConfederationRoleHarness`].
#[must_use]
pub fn confederation_frr_external_ip(subnet: Subnet) -> String {
    subnet.host_str(40)
}

/// Writes an FRR bgpd config for a peer outside the confederation that runs
/// RFC 9234 with the Peer Role toward ironbgpd (`neighbor ... local-role
/// peer`).
///
/// FRR then applies RFC 9234 §5 ingress rule 2 to what ironbgpd sends: "If a
/// route with the OTC Attribute is received from a Peer ... and the Attribute
/// has a value that is not equal to the remote (i.e., Peer's) AS number, then
/// it is a route leak and MUST be considered ineligible." The remote AS FRR
/// sees is [`CONFEDERATION_ID`], so FRR is an independent oracle of the OTC
/// value ironbgpd adds on egress from the confederation.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_frr_config_external_peer_role(ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp frr external peer-role config");
    write!(
        f,
        "
frr defaults traditional

router bgp {CONFEDERATION_FRR_EXTERNAL_AS}
 bgp router-id 1.0.0.4
 no bgp ebgp-requires-policy
 neighbor {ironbgpd_ip} remote-as {CONFEDERATION_ID}
 neighbor {ironbgpd_ip} passive
 neighbor {ironbgpd_ip} local-role peer
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
 exit-address-family
exit
"
    )
    .expect("write frr external peer-role config");
    f
}

/// Writes the ironbgpd config for [`ConfederationRoleHarness`]: the
/// [`ConfederationHarness`] topology, with Roles. ironbgpd is the Customer of
/// the FRR member (`role = "customer"`: the member is its Provider, so RFC 9234
/// §5 ingress rule 3 adds OTC = [`CONFEDERATION_FRR_MEMBER_AS`] to the
/// member's route), the lateral Peer of the external FRR, and has no Role
/// toward the external GoBGP peer.
///
/// # Panics
///
/// Panics if the temporary file cannot be created or written.
#[must_use]
pub fn write_daemon_config_confederation_roles(
    frr_ip: Ipv4Addr,
    external_ip: Ipv4Addr,
    frr_external_ip: Ipv4Addr,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd confederation-roles config");
    write!(
        f,
        r#"
[daemon]
local_as         = {CONFEDERATION_IRONBGPD_MEMBER_AS}
bgp_id           = "10.0.0.2"
hold_time        = 9
grpc_port        = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
confederation_id = {CONFEDERATION_ID}

[[peers]]
address              = "{frr_ip}"
port                 = {GOBGPD_BGP_PORT}
remote_as            = {CONFEDERATION_FRR_MEMBER_AS}
confederation_member = true
role                 = "customer"
import_default       = "accept"
export_default       = "accept"

[[peers]]
address        = "{external_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {CONFEDERATION_EXTERNAL_AS}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{frr_external_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {CONFEDERATION_FRR_EXTERNAL_AS}
role           = "peer"
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd confederation-roles config");
    f
}

/// The OTC values on `prefix`'s paths in FRR's BGP table (`show bgp ipv4
/// unicast <prefix> json`, each path's `otc`), or `Ok(None)` if FRR has no
/// such prefix. A path without an OTC is listed as `None`.
///
/// # Errors
///
/// As [`frr_route_otc_from`]: a failed `docker exec`/`vtysh` run or output
/// that is not FRR's JSON object is an error, never an absent route.
pub fn frr_route_otc(container_id: &str, prefix: &str) -> Result<Option<Vec<Option<u64>>>, String> {
    let out = Command::new("docker")
        .args([
            "exec",
            container_id,
            "vtysh",
            "-c",
            &format!("show bgp ipv4 unicast {prefix} json"),
        ])
        .output()
        .map_err(|e| format!("could not run docker exec in {container_id}: {e}"))?;
    frr_route_otc_from(out.status.success(), &out.stdout, &out.stderr)
        .map_err(|e| format!("observing {prefix} in {container_id}: {e}"))
}

/// Reads one `show bgp ipv4 unicast <prefix> json` run for [`frr_route_otc`].
///
/// Only a successful run that printed a JSON object is an observation. An
/// object without `paths` (FRR prints `{}` for a prefix not in its table) is
/// absence; `paths` that is not an array is an error.
///
/// # Errors
///
/// Returns `Err(String)` when `success` is false, `stdout` is not a JSON
/// object, or its `paths` is not an array.
pub fn frr_route_otc_from(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<Option<Vec<Option<u64>>>, String> {
    if !success {
        return Err(format!(
            "`vtysh show bgp` failed; stderr: {}",
            String::from_utf8_lossy(stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(stdout);
    let Ok(serde_json::Value::Object(route)) = serde_json::from_str(text.trim()) else {
        return Err(format!(
            "`vtysh show bgp` printed no JSON object: {:?}",
            text.trim()
        ));
    };
    let Some(paths) = route.get("paths") else {
        return Ok(None);
    };
    let paths = paths
        .as_array()
        .ok_or_else(|| format!("`paths` is not an array: {paths}"))?;
    Ok(Some(
        paths
            .iter()
            .map(|p| p.get("otc").and_then(serde_json::Value::as_u64))
            .collect(),
    ))
}

/// Whether `prefix` is in GoBGP's IPv4 global RIB, from one checked
/// observation ([`gobgp_rib_holds`]), given at most 10 s.
///
/// # Errors
///
/// Returns `Err(String)` if the RIB cannot be observed: Docker cannot be run,
/// the container or `gobgp` fails or does not answer in time, or the output
/// cannot be read. That is not evidence the prefix is absent.
pub async fn gobgp_rib_contains(container_id: &str, prefix: &str) -> Result<bool, String> {
    observe_gobgp_rib(DOCKER, container_id, prefix, false, Duration::from_secs(10)).await
}

/// [`ConfederationHarness`]'s topology with RFC 9234 Roles, plus a second
/// peer outside the confederation: an external FRR in the Peer Role.
///
/// - FRR member ([`CONFEDERATION_FRR_MEMBER_AS`]) announces
///   [`CONFEDERATION_FRR_ROUTE`]. ironbgpd's Role toward it is Customer, so
///   the route gets OTC = the member's Member-AS Number on ingress (§5
///   ingress 3), and RFC 9234 §5 then forbids it from leaving the
///   confederation.
/// - External GoBGP ([`CONFEDERATION_EXTERNAL_AS`], no Role) announces
///   [`CONFEDERATION_EXTERNAL_ROUTE`] without OTC. ironbgpd adds an OTC when
///   sending it to the external FRR (§5 egress 1), which must be
///   [`CONFEDERATION_ID`].
/// - External FRR ([`CONFEDERATION_FRR_EXTERNAL_AS`], Peer Role both sides)
///   checks that OTC by ingress rule 2.
pub struct ConfederationRoleHarness {
    // Containers must drop before the network (declaration order = drop order).
    _frr: ContainerGuard,
    _frr_external: ContainerGuard,
    _external: ContainerGuard,
    _ironbgpd: ContainerGuard,
    _configs: Vec<NamedTempFile>,
    pub client: IronbgpClient,
    /// Container ID of the FRR member.
    pub frr_id: String,
    /// Container ID of the external FRR (Peer Role).
    pub frr_external_id: String,
    /// Container ID of the external GoBGP (no Role).
    pub external_id: String,
    _network: DockerNetwork,
}

impl ConfederationRoleHarness {
    /// Starts the four speakers, waits for the three sessions to reach
    /// `Established`, then announces [`CONFEDERATION_EXTERNAL_ROUTE`] from
    /// GoBGP.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or a session doesn't reach
    /// `Established` within 30s.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-confederation-role-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::CONFEDERATION);
        let frr_ip_str = confederation_frr_ip(network.subnet());
        let ironbgp_ip_str = confederation_ironbgpd_ip(network.subnet());
        let external_ip_str = confederation_external_ip(network.subnet());
        let frr_external_ip_str = confederation_frr_external_ip(network.subnet());

        let start_frr = |name: &str, ip: &str, config: &NamedTempFile| {
            let guard = docker_start_with_caps(
                &format!("{name}-{test_id}"),
                FRR_IMAGE,
                &network_name,
                Some(ip),
                true,
                true,
                config.path().to_str().unwrap(),
                "/etc/frr/frr.conf",
                None,
                None,
            );
            wait_container_healthy(&guard.0, Duration::from_secs(60));
            guard
        };
        let frr_config = write_frr_config_confederation(&ironbgp_ip_str);
        let frr = start_frr("frr-confed-role-member", &frr_ip_str, &frr_config);
        let frr_external_config = write_frr_config_external_peer_role(&ironbgp_ip_str);
        let frr_external = start_frr(
            "frr-confed-role-external",
            &frr_external_ip_str,
            &frr_external_config,
        );

        let external_config = write_gobgp_config_confederation_external();
        let external = docker_start(
            &format!("gobgp-confed-role-external-{test_id}"),
            GOBGPD_IMAGE,
            &network_name,
            Some(&external_ip_str),
            false,
            external_config.path().to_str().unwrap(),
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );
        wait_container_healthy(&external.0, Duration::from_secs(30));

        let frr_ip: Ipv4Addr = frr_ip_str.parse().unwrap();
        let external_ip: Ipv4Addr = external_ip_str.parse().unwrap();
        let frr_external_ip: Ipv4Addr = frr_external_ip_str.parse().unwrap();
        let ironbgpd_config =
            write_daemon_config_confederation_roles(frr_ip, external_ip, frr_external_ip);
        let ironbgpd = docker_start(
            &format!("ironbgpd-confed-role-{test_id}"),
            IRONBGPD_IMAGE,
            &network_name,
            Some(&ironbgp_ip_str),
            false,
            ironbgpd_config.path().to_str().unwrap(),
            "/etc/ironbgpd.toml",
            Some(grpc_host_port),
            Some("/etc/ironbgpd.toml"),
        );

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for ConfederationRoleHarness");
        for (ip, who) in [
            (frr_ip, "the FRR member"),
            (external_ip, "the external GoBGP peer"),
            (frr_external_ip, "the external FRR peer (Peer Role)"),
        ] {
            wait_for_established(&mut client, ip, Duration::from_secs(30))
                .await
                .unwrap_or_else(|e| panic!("session with {who} not Established: {e:?}"));
        }
        confederation_gobgp_announce_external(&external.0, external_ip);

        ConfederationRoleHarness {
            frr_id: frr.0.clone(),
            frr_external_id: frr_external.0.clone(),
            external_id: external.0.clone(),
            _frr: frr,
            _frr_external: frr_external,
            _external: external,
            _ironbgpd: ironbgpd,
            _configs: vec![
                frr_config,
                frr_external_config,
                external_config,
                ironbgpd_config,
            ],
            client,
            _network: network,
        }
    }
}

// ── SelectionDeferralHarness (RFC 4724 §4.1 real interop) ──────────────────────

/// Prefix [`MOCK_BGP_GR_PEER_IMAGE`] announces in every
/// [`SelectionDeferralHarness`] scenario — see `src/bin/mock_bgp_gr_peer.rs`'s
/// `TEST_PREFIX` constant (kept in sync manually; there is no shared crate
/// boundary between the mock binary and this harness).
pub const SELECTION_DEFERRAL_TEST_PREFIX: &str = "10.150.0.0/24";

/// Writes an ironbgpd config for [`SelectionDeferralHarness`]: two peers —
/// `source` (the GR-capable mock, [`MOCK_BGP_GR_PEER_IMAGE`]) and `observer`
/// (a plain GoBGP peer with no GR involvement) — and `selection_deferral_time`
/// set to `deferral_secs`. Deliberately does **not** set `restarting = true`:
/// per `selection_deferral_time`'s own doc comment, the feature applies on
/// every startup independently of that flag.
fn write_daemon_config_selection_deferral(
    source_ip: Ipv4Addr,
    source_as: u32,
    deferral_secs: u16,
    observer_ip: Ipv4Addr,
    observer_as: u32,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd selection-deferral config");
    write!(
        f,
        r#"
[daemon]
local_as                = 65002
bgp_id                  = "10.0.0.2"
hold_time               = 9
grpc_port               = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
selection_deferral_time = {deferral_secs}

[[peers]]
address        = "{source_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {source_as}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{observer_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {observer_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd selection-deferral config");
    f
}

/// Real interop harness for RFC 4724 §4.1 (Restarting-Speaker
/// Selection_Deferral_Timer): ironbgpd (`selection_deferral_time` set),
/// a GracefulRestart-capable mock peer ([`MOCK_BGP_GR_PEER_IMAGE`], AS 65001 —
/// the "source" whose EOR behavior each test scenario controls), and a
/// plain GoBGP peer (AS 65003, no GR involvement — the "observer" whose RIB
/// proves whether ironbgpd has released deferred outbound advertisement
/// yet).
///
/// Closes the gap identified in review of PR #50: the existing unit-level
/// coverage (`crates/ironbgpd/src/daemon/mod.rs`'s `selection_deferral_tests`)
/// operates directly on `DaemonState`, bypassing TOML config parsing, real
/// OPEN capability negotiation, real wire-encoded EOR receipt, the
/// `tokio::select!` timer branch, and delivery of the catch-up dump over a
/// real BGP session — this harness exercises the complete path.
pub struct SelectionDeferralHarness {
    // Containers must drop before the network (declaration order = drop order).
    _source: ContainerAsync<GenericImage>,
    _observer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _observer_config: NamedTempFile,
    _daemon_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the GR-capable mock source peer.
    pub source_id: String,
    /// Container ID of the plain GoBGP observer peer.
    pub observer_id: String,
    /// IP of the observer container as seen by ironbgpd — use with
    /// `wait_for_gobgp_rib_entry`.
    pub observer_addr: Ipv4Addr,
    /// Container ID of the ironbgpd container.
    pub ironbgpd_id: String,
    _network: DockerNetwork,
}

impl SelectionDeferralHarness {
    /// Starts all three containers, waits for both BGP sessions to reach
    /// `Established`, and returns once the harness is ready for a test to
    /// poll `client`/`observer_id`. `scenario` selects
    /// `mock_bgp_gr_peer.rs`'s behavior (`"withhold-eor"` or
    /// `"restart-time-zero-delayed-eor"`); `deferral_secs` is ironbgpd's
    /// own `selection_deferral_time`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or either session doesn't
    /// reach `Established` within 30s.
    pub async fn new(scenario: &str, deferral_secs: u16) -> Self {
        const SOURCE_AS: u32 = 65001;
        const OBSERVER_AS: u32 = 65003;

        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-selection-deferral-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // ── GR-capable mock source peer ───────────────────────────────────
        let source = GenericImage::new(MOCK_BGP_GR_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd([scenario])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-gr-peer-{test_id}"))
            .start()
            .await
            .expect("start mock BGP GR peer container");
        let source_id = source.id().to_owned();
        let source_addr = container_network_ip(&source_id, &network_name);

        // ── Plain GoBGP observer (no GR involvement) ──────────────────────
        let observer_config = write_gobgp_config_with_as(OBSERVER_AS);
        let observer_config_path = observer_config.path().to_str().unwrap().to_owned();

        let observer = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-selection-deferral-observer-{test_id}"))
            .with_mount(Mount::bind_mount(
                observer_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd observer container");
        let observer_id = observer.id().to_owned();
        let observer_addr = container_network_ip(&observer_id, &network_name);

        // ── ironbgpd ──────────────────────────────────────────────────
        let daemon_config = write_daemon_config_selection_deferral(
            source_addr,
            SOURCE_AS,
            deferral_secs,
            observer_addr,
            OBSERVER_AS,
        );
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-selection-deferral-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd container");
        let ironbgpd_id = ironbgpd.id().to_owned();

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for SelectionDeferralHarness");

        wait_for_established(&mut client, source_addr, Duration::from_secs(30))
            .await
            .expect(
                "BGP session with the GR-capable source peer did not reach Established within 30 s",
            );
        wait_for_established(&mut client, observer_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with the observer peer did not reach Established within 30 s");

        Self {
            _source: source,
            _observer: observer,
            _ironbgpd: ironbgpd,
            _observer_config: observer_config,
            _daemon_config: daemon_config,
            client,
            source_id,
            observer_id,
            observer_addr,
            ironbgpd_id,
            _network: network,
        }
    }

    /// Signals `mock_bgp_gr_peer`'s `restart-time-zero-delayed-eor` scenario
    /// to send its held-back End-of-RIB now, via `docker exec ... nc -z`
    /// against the mock's own control port. Only meaningful when the
    /// harness was constructed with that scenario.
    ///
    /// Replaces an earlier fixed-wall-clock delay inside the mock (flagged
    /// by code review on PR #52: a fixed sleep there raced against
    /// harness-startup/session-establishment overhead that isn't bounded by
    /// anything the mock controls) with a real synchronization point: the
    /// mock blocks indefinitely until this signal arrives, so a test that
    /// calls this only after its own negative ("not yet released") check is
    /// deterministically guaranteed to have observed the pre-EOR state.
    ///
    /// Goes through `docker exec` rather than a raw `TcpStream::connect`
    /// from the test process directly to the container's docker-network IP
    /// — on Docker Desktop (containers run inside a VM), the host has no
    /// route to that IP at all, unlike a bare-Linux Docker host; every
    /// other cross-container signal in this file already goes through
    /// `docker exec` or a mapped host port for the same reason (see
    /// `external_withdraw`, `scrape_metrics_text`).
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn release_delayed_eor(&self) {
        /// Kept in sync manually with `EOR_RELEASE_CONTROL_PORT` in
        /// `mock_bgp_gr_peer.rs` — no shared crate boundary.
        const EOR_RELEASE_CONTROL_PORT: u16 = 1790;
        let status = Command::new("docker")
            .args(["exec", &self.source_id])
            .args([
                "nc",
                "-z",
                "127.0.0.1",
                &EOR_RELEASE_CONTROL_PORT.to_string(),
            ])
            .status()
            .expect("docker exec nc -z against mock_bgp_gr_peer's EOR-release control port");
        assert!(
            status.success(),
            "release_delayed_eor: docker exec nc -z failed: {status}"
        );
    }
}

/// Writes an ironbgpd config for [`TwoSourceSelectionDeferralHarness`]:
/// three peers — `source_first` and `source_second` (both GR-capable mocks,
/// [`MOCK_BGP_GR_PEER_IMAGE`], under distinct AS numbers) and `observer` (a
/// plain GoBGP peer, no GR involvement) — and `selection_deferral_time` set
/// to `deferral_secs`.
fn write_daemon_config_selection_deferral_two_sources(
    source_first_ip: Ipv4Addr,
    source_first_as: u32,
    source_second_ip: Ipv4Addr,
    source_second_as: u32,
    deferral_secs: u16,
    observer_ip: Ipv4Addr,
    observer_as: u32,
) -> NamedTempFile {
    let mut f =
        NamedTempFile::new().expect("create temp ironbgpd two-source selection-deferral config");
    write!(
        f,
        r#"
[daemon]
local_as                = 65002
bgp_id                  = "10.0.0.2"
hold_time               = 9
grpc_port               = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
selection_deferral_time = {deferral_secs}

[[peers]]
address        = "{source_first_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {source_first_as}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{source_second_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {source_second_as}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{observer_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {observer_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd two-source selection-deferral config");
    f
}

/// Real interop harness proving RFC 4724 §4.1's Selection_Deferral_Timer
/// wait-set is evaluated over the **full configured peer set**, not
/// satisfied by any single peer's End-of-RIB: two independent GR-capable
/// mock peers (`source_first` — [`MOCK_BGP_GR_PEER_IMAGE`]'s `eor-immediately`
/// scenario, sends its EOR the instant the handshake completes — and
/// `source_second`, typically `withhold-eor`, which never sends one) plus a
/// plain GoBGP observer.
///
/// Closes the gap identified in Codex's follow-up review of the PR #50 gap
/// closure: the single-source [`SelectionDeferralHarness`] cannot
/// distinguish "the wait-set correctly requires every configured GR peer"
/// from "the wait-set incorrectly releases as soon as any one peer sends
/// EOR" — both produce the same observable behavior with only one GR peer
/// configured. `daemon/deferral.rs`'s own unit tests already prove the
/// underlying `recompute` algorithm requires all peers (a first design
/// draft that only checked established peers was caught during planning
/// review — see that module's doc comment) — this harness is the first
/// proof of the same property through a real, complete BGP session pair.
pub struct TwoSourceSelectionDeferralHarness {
    // Containers must drop before the network (declaration order = drop order).
    _source_first: ContainerAsync<GenericImage>,
    _source_second: ContainerAsync<GenericImage>,
    _observer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _observer_config: NamedTempFile,
    _daemon_config: NamedTempFile,
    pub client: IronbgpClient,
    /// IP of the observer container as seen by ironbgpd — use with
    /// `wait_for_gobgp_rib_entry`/`gobgp_rib_text`.
    pub observer_addr: Ipv4Addr,
    pub observer_id: String,
    _network: DockerNetwork,
}

impl TwoSourceSelectionDeferralHarness {
    /// Starts all four containers, waits for all three BGP sessions to
    /// reach `Established`, and returns once the harness is ready.
    /// `scenario_first`/`scenario_second` select each source's
    /// `mock_bgp_gr_peer.rs` behavior; `deferral_secs` is ironbgpd's own
    /// `selection_deferral_time`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or any session doesn't
    /// reach `Established` within 30s.
    pub async fn new(scenario_first: &str, scenario_second: &str, deferral_secs: u16) -> Self {
        // Both mock instances advertise AS 65001 regardless of scenario —
        // mock_bgp_gr_peer.rs's MOCK_AS is a fixed const, not parameterized
        // by the CLI scenario argument.
        const SOURCE_FIRST_AS: u32 = 65001;
        const SOURCE_SECOND_AS: u32 = 65001;
        const OBSERVER_AS: u32 = 65003;

        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-selection-deferral-2src-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // ── Two GR-capable mock source peers ──────────────────────────────
        let source_first = GenericImage::new(MOCK_BGP_GR_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd([scenario_first])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-gr-peer-a-{test_id}"))
            .start()
            .await
            .expect("start mock BGP GR peer container (source_first)");
        let source_first_id = source_first.id().to_owned();
        let source_first_addr = container_network_ip(&source_first_id, &network_name);

        let source_second = GenericImage::new(MOCK_BGP_GR_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd([scenario_second])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-gr-peer-b-{test_id}"))
            .start()
            .await
            .expect("start mock BGP GR peer container (source_second)");
        let source_second_id = source_second.id().to_owned();
        let source_second_addr = container_network_ip(&source_second_id, &network_name);

        // ── Plain GoBGP observer (no GR involvement) ──────────────────────
        let observer_config = write_gobgp_config_with_as(OBSERVER_AS);
        let observer_config_path = observer_config.path().to_str().unwrap().to_owned();

        let observer = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-selection-deferral-2src-observer-{test_id}"))
            .with_mount(Mount::bind_mount(
                observer_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd observer container");
        let observer_id = observer.id().to_owned();
        let observer_addr = container_network_ip(&observer_id, &network_name);

        // ── ironbgpd ──────────────────────────────────────────────────
        let daemon_config = write_daemon_config_selection_deferral_two_sources(
            source_first_addr,
            SOURCE_FIRST_AS,
            source_second_addr,
            SOURCE_SECOND_AS,
            deferral_secs,
            observer_addr,
            OBSERVER_AS,
        );
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-selection-deferral-2src-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for TwoSourceSelectionDeferralHarness");

        wait_for_established(&mut client, source_first_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with source_first did not reach Established within 30 s");
        wait_for_established(&mut client, source_second_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with source_second did not reach Established within 30 s");
        wait_for_established(&mut client, observer_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with the observer peer did not reach Established within 30 s");

        Self {
            _source_first: source_first,
            _source_second: source_second,
            _observer: observer,
            _ironbgpd: ironbgpd,
            _observer_config: observer_config,
            _daemon_config: daemon_config,
            client,
            observer_addr,
            observer_id,
            _network: network,
        }
    }
}

// ── UnknownTransitiveAttrHarness (RFC 4271 §5 real relay) ───────────────────────

/// Prefix [`MOCK_BGP_ATTR_PEER_IMAGE`]'s `source` role announces — see
/// `src/bin/mock_bgp_attr_peer.rs`'s `TEST_PREFIX` constant (kept in sync
/// manually; there is no shared crate boundary between the mock binary and
/// this harness).
pub const UNKNOWN_TRANSITIVE_ATTR_TEST_PREFIX: &str = "10.160.0.0/24";

/// Writes an ironbgpd config for [`UnknownTransitiveAttrHarness`]: two
/// peers — `source` and `observer` (both [`MOCK_BGP_ATTR_PEER_IMAGE`],
/// running its `source`/`observer` roles respectively) — with
/// `import_default`/`export_default` both `"accept"` so the route flows
/// freely from source through to observer.
fn write_daemon_config_unknown_transitive_attr(
    source_ip: Ipv4Addr,
    source_as: u32,
    observer_ip: Ipv4Addr,
    observer_as: u32,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd unknown-transitive-attr config");
    write!(
        f,
        r#"
[daemon]
local_as   = 65002
bgp_id     = "10.0.0.2"
hold_time  = 9
grpc_port  = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}

[[peers]]
address        = "{source_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {source_as}
import_default = "accept"
export_default = "accept"

[[peers]]
address        = "{observer_ip}"
port           = {GOBGPD_BGP_PORT}
remote_as      = {observer_as}
import_default = "accept"
export_default = "accept"
"#
    )
    .expect("write ironbgpd unknown-transitive-attr config");
    f
}

/// Real interop harness for RFC 4271 §5's unrecognized-transitive-attribute
/// relay: ironbgpd between a `source` mock (injects an unrecognized
/// transitive attribute plus an unrecognized non-transitive negative
/// control) and an `observer` mock (decodes ironbgpd's re-advertised
/// UPDATE with the real wire codec — a GoBGP CLI's rendered RIB text is not
/// precise enough to assert an exact flags octet).
///
/// Closes the gap identified in Codex's review: the existing coverage for
/// this feature is decode-level and daemon-storage-level only; nothing
/// proves the full decode → storage → RIB → outbound-reconstruction →
/// encode pipeline through a real two-hop relay.
pub struct UnknownTransitiveAttrHarness {
    // Containers must drop before the network (declaration order = drop order).
    _source: ContainerAsync<GenericImage>,
    _observer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _daemon_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the observer mock — pass to `wait_for_docker_log`.
    pub observer_id: String,
    _network: DockerNetwork,
}

impl UnknownTransitiveAttrHarness {
    /// Starts all three containers and waits for both BGP sessions to reach
    /// `Established`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or either session doesn't
    /// reach `Established` within 30s.
    pub async fn new() -> Self {
        // Both mock instances advertise AS 65001 regardless of role —
        // mock_bgp_attr_peer.rs's MOCK_AS is a fixed const, not
        // parameterized by the CLI role argument.
        const SOURCE_AS: u32 = 65001;
        const OBSERVER_AS: u32 = 65001;

        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-unknown-transitive-attr-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // ── source mock (injects the unrecognized attributes) ─────────────
        let source = GenericImage::new(MOCK_BGP_ATTR_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["source"])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-attr-peer-source-{test_id}"))
            .start()
            .await
            .expect("start mock BGP attr peer container (source)");
        let source_id = source.id().to_owned();
        let source_addr = container_network_ip(&source_id, &network_name);

        // ── observer mock (decodes ironbgpd's re-advertised UPDATE) ────
        let observer = GenericImage::new(MOCK_BGP_ATTR_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["observer"])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-attr-peer-observer-{test_id}"))
            .start()
            .await
            .expect("start mock BGP attr peer container (observer)");
        let observer_id = observer.id().to_owned();
        let observer_addr = container_network_ip(&observer_id, &network_name);

        // ── ironbgpd ──────────────────────────────────────────────────
        let daemon_config = write_daemon_config_unknown_transitive_attr(
            source_addr,
            SOURCE_AS,
            observer_addr,
            OBSERVER_AS,
        );
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-unknown-transitive-attr-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for UnknownTransitiveAttrHarness");

        wait_for_established(&mut client, source_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with the source peer did not reach Established within 30 s");
        wait_for_established(&mut client, observer_addr, Duration::from_secs(30))
            .await
            .expect("BGP session with the observer peer did not reach Established within 30 s");

        Self {
            _source: source,
            _observer: observer,
            _ironbgpd: ironbgpd,
            _daemon_config: daemon_config,
            client,
            observer_id,
            _network: network,
        }
    }
}

// ── As4PathConfedHarness (RFC 6793 §4 / RFC 5065 AS4_PATH real relay) ───────────

/// Prefix [`MOCK_BGP_AS4PATH_PEER_IMAGE`]'s `confed-source` role
/// announces — see `src/bin/mock_bgp_as4path_peer.rs`'s `TEST_PREFIX`
/// constant (kept in sync manually).
pub const AS4PATH_CONFED_TEST_PREFIX: &str = "10.170.0.0/24";

/// Writes an ironbgpd config for [`As4PathConfedHarness`]: a confederation
/// identifier, and two peers — `source` and `observer` — both marked
/// `confederation_member = true` (both mock instances play a fellow
/// Member-AS, per RFC 5065 §5.3's requirement that AS_PATH toward a
/// `ConfedMember` peer follows the same rules as an internal peer, i.e.
/// confed segments are NOT stripped — the opposite of the `External` case).
fn write_daemon_config_as4path_confed(
    source_ip: Ipv4Addr,
    source_as: u32,
    observer_ip: Ipv4Addr,
    observer_as: u32,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create temp ironbgpd AS4_PATH-confed config");
    write!(
        f,
        r#"
[daemon]
local_as         = 65002
bgp_id           = "10.0.0.2"
hold_time        = 9
grpc_port        = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
confederation_id = {CONFEDERATION_ID}

[[peers]]
address              = "{source_ip}"
port                 = {GOBGPD_BGP_PORT}
remote_as            = {source_as}
confederation_member = true
import_default       = "accept"
export_default       = "accept"

[[peers]]
address              = "{observer_ip}"
port                 = {GOBGPD_BGP_PORT}
remote_as            = {observer_as}
confederation_member = true
import_default       = "accept"
export_default       = "accept"
"#
    )
    .expect("write ironbgpd AS4_PATH-confed config");
    f
}

/// Real interop harness for RFC 6793 §4's AS_TRANS/AS4_PATH downgrade
/// combined with RFC 5065 §5.3's confederation exception: ironbgpd
/// relays a route from a four-byte-ASN-capable `confed-source` (AS_PATH
/// leads with `AS_CONFED_SEQUENCE`, followed by a 4-byte ASN) to a
/// two-byte-ASN-only `two-byte-observer` — both classified
/// `PeerType::ConfedMember`.
///
/// Closes the gap identified in review: `crates/ironbgpd/src/outbound.rs`'s
/// `as4.strip_confed_segments()` call (RFC 6793 §§3, 4.2.2: confed segments
/// "are declared invalid for the AS4_PATH attribute and MUST NOT be
/// included") had unit coverage only — nothing proved the real wire codec
/// on both ends produces the same shape: wire AS_PATH keeping the confed
/// segment (correct for a `ConfedMember` destination) while AS4_PATH
/// excludes it.
pub struct As4PathConfedHarness {
    // Containers must drop before the network (declaration order = drop order).
    _source: ContainerAsync<GenericImage>,
    _observer: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _daemon_config: NamedTempFile,
    pub client: IronbgpClient,
    /// Container ID of the observer mock — pass to `wait_for_docker_log`.
    pub observer_id: String,
    _network: DockerNetwork,
}

impl As4PathConfedHarness {
    /// Starts all three containers and waits for both BGP sessions to reach
    /// `Established`.
    ///
    /// # Panics
    ///
    /// Panics if any container fails to start, or either session doesn't
    /// reach `Established` within 30s.
    pub async fn new() -> Self {
        const SOURCE_AS: u32 = 65010;
        const OBSERVER_AS: u32 = 65020;

        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();
        let network_name = format!("ironbgp-as4path-confed-test-{test_id}");
        let network = DockerNetwork::create_in(network_name.clone(), SubnetPool::TEN);

        // ── confed-source (four-byte-ASN-capable) ─────────────────────────
        let source = GenericImage::new(MOCK_BGP_AS4PATH_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["confed-source"])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-as4path-peer-source-{test_id}"))
            .start()
            .await
            .expect("start mock BGP AS4_PATH peer container (confed-source)");
        let source_id = source.id().to_owned();
        let source_addr = container_network_ip(&source_id, &network_name);

        // ── two-byte-observer (no FourByteAsn capability) ─────────────────
        let observer = GenericImage::new(MOCK_BGP_AS4PATH_PEER_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["two-byte-observer"])
            .with_network(&network_name)
            .with_container_name(format!("mock-bgp-as4path-peer-observer-{test_id}"))
            .start()
            .await
            .expect("start mock BGP AS4_PATH peer container (two-byte-observer)");
        let observer_id = observer.id().to_owned();
        let observer_addr = container_network_ip(&observer_id, &network_name);

        // ── ironbgpd ──────────────────────────────────────────────────
        let daemon_config =
            write_daemon_config_as4path_confed(source_addr, SOURCE_AS, observer_addr, OBSERVER_AS);
        let daemon_config_path = daemon_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-as4path-confed-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(daemon_config_path, "/etc/ironbgpd.toml"))
            .start()
            .await
            .expect("start ironbgpd container");

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("IronbgpClient::connect for As4PathConfedHarness");

        wait_for_established(&mut client, source_addr, Duration::from_secs(30))
            .await
            .expect(
                "BGP session with the confed-source peer did not reach Established within 30 s",
            );
        wait_for_established(&mut client, observer_addr, Duration::from_secs(30))
            .await
            .expect(
                "BGP session with the two-byte-observer peer did not reach Established within 30 s",
            );

        Self {
            _source: source,
            _observer: observer,
            _ironbgpd: ironbgpd,
            _daemon_config: daemon_config,
            client,
            observer_id,
            _network: network,
        }
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────
//
// These tests cover the pure path-calculation helpers that do not require
// Docker.  They are intentionally lightweight — just enough to execute the
// code paths that the e2e Docker harness is the only other caller of.
//
// Note: `std::env::set_var` / `remove_var` require `unsafe` on Rust 1.86+,
// and this crate forbids unsafe code.  The `CARGO_TARGET_DIR` override branch
// is therefore only exercised by the Docker harness itself, not here.

// ── DynamicPeerHarness ────────────────────────────────────────────────────────

/// A test environment where `ironbgpd` starts with **no** statically
/// configured peers and a `gobgpd` container is available for dynamic
/// peer tests.
///
/// Unlike [`Harness`], no BGP session is pre-established — tests call
/// [`ironbgp_client::DaemonClient::add_peer`] themselves and then poll
/// [`wait_for_established`] to confirm the session came up.
///
/// All resources are cleaned up on drop.
///
/// # Panics
///
/// [`DynamicPeerHarness::new`] panics if Docker is not running or either
/// image has not been built (`just e2e`).
pub struct DynamicPeerHarness {
    _gobgpd: ContainerAsync<GenericImage>,
    _ironbgpd: ContainerAsync<GenericImage>,
    _gobgpd_config: NamedTempFile,
    _ironbgpd_config: NamedTempFile,
    pub client: IronbgpClient,
    /// IP address that `gobgpd` occupies on the shared Docker bridge network.
    /// Pass this to `add_peer` as the peer address.
    pub gobgp_ip: Ipv4Addr,
    /// Container ID of `gobgpd` — used for `gobgp_announce` / `gobgp_withdraw`.
    pub gobgpd_id: String,
    _network: DockerNetwork,
}

impl DynamicPeerHarness {
    /// Stand up `gobgpd` (passive, AS 65001) and `ironbgpd` (AS 65002)
    /// with **no** static peer configuration.
    ///
    /// Returns immediately once both containers are healthy — no BGP session
    /// is awaited.
    ///
    /// # Panics
    ///
    /// Panics if Docker is not running or either image is missing.
    pub async fn new() -> Self {
        let test_id = alloc_test_id();
        let grpc_host_port = alloc_grpc_port();

        let network_name = format!("ironbgp-dynamic-test-{test_id}");
        let network = DockerNetwork::create(network_name.clone());

        let gobgpd_config = write_gobgp_config();
        let gobgpd_config_path = gobgpd_config.path().to_str().unwrap().to_owned();

        let gobgpd = GenericImage::new(GOBGPD_IMAGE, "latest")
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_network(&network_name)
            .with_container_name(format!("gobgpd-dynamic-{test_id}"))
            .with_mount(Mount::bind_mount(
                gobgpd_config_path,
                "/etc/gobgp/gobgpd.conf",
            ))
            .start()
            .await
            .expect("start gobgpd container for DynamicPeerHarness");

        let gobgpd_id = gobgpd.id().to_owned();
        let gobgp_ip = container_network_ip(&gobgpd_id, &network_name);

        // ironbgpd config with no peers — dynamic adds will add them at runtime.
        let ironbgpd_config = write_daemon_config(&[]);
        let ironbgpd_config_path = ironbgpd_config.path().to_str().unwrap().to_owned();

        let ironbgpd = ironbgpd_image()
            .with_wait_for(WaitFor::Healthcheck(HealthWaitStrategy::default()))
            .with_cmd(["/etc/ironbgpd.toml"])
            .with_network(&network_name)
            .with_container_name(format!("ironbgpd-dynamic-{test_id}"))
            .with_mapped_port(grpc_host_port, ContainerPort::Tcp(IRONBGPD_GRPC_PORT))
            .with_mount(Mount::bind_mount(
                ironbgpd_config_path,
                "/etc/ironbgpd.toml",
            ))
            .start()
            .await
            .expect("start ironbgpd container for DynamicPeerHarness");

        let client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_host_port}"))
            .expect("connect IronbgpClient for DynamicPeerHarness");

        Self {
            _gobgpd: gobgpd,
            _ironbgpd: ironbgpd,
            _gobgpd_config: gobgpd_config,
            _ironbgpd_config: ironbgpd_config,
            client,
            gobgp_ip,
            gobgpd_id,
            _network: network,
        }
    }

    /// Announce an IPv4 prefix from the GoBGP container into ironbgpd's
    /// Adj-RIB-In.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_announce(&self, prefix: &str, nexthop: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args([
                "gobgp", "global", "rib", "add", prefix, "nexthop", nexthop, "origin", "igp",
            ])
            .status()
            .expect("docker exec gobgp announce");
        assert!(status.success(), "gobgp announce {prefix} failed: {status}");
    }

    /// Withdraw an IPv4 prefix from the GoBGP container's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the command exits non-zero.
    pub fn gobgp_withdraw(&self, prefix: &str) {
        let status = Command::new("docker")
            .args(["exec", &self.gobgpd_id])
            .args(["gobgp", "global", "rib", "del", prefix])
            .status()
            .expect("docker exec gobgp withdraw");
        assert!(status.success(), "gobgp withdraw {prefix} failed: {status}");
    }
}

/// Polls `list_peers` until the peer with `address` is absent (i.e., not
/// returned by the daemon), then returns `Ok(())`.
///
/// Use this after calling `remove_peer` to confirm teardown completed.
///
/// # Errors
///
/// Returns `Err(String)` if `timeout` expires before the peer disappears.
pub async fn wait_for_peer_absent(
    client: &mut IronbgpClient,
    address: Ipv4Addr,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for peer {address} to be removed from list_peers"
            ));
        }
        if let Ok(peers) = client.list_peers().await {
            let target = IpAddr::V4(address);
            if !peers.iter().any(|p| p.address == target) {
                return Ok(());
            }
        }
        // gRPC call failed — daemon may be restarting; keep polling.
    }
}

// ── GrReconnectHarness (RFC 4724 §4.2: session loss and re-establishment) ───

/// The two routes a [`GrReconnectHarness`] speaker holds before its session is
/// lost: `GR_KEPT_PREFIX` is announced again afterwards, `GR_DROPPED_PREFIX`
/// is not. Match `TEST_PREFIX` and `UNREFRESHED_PREFIX` in
/// `mock_bgp_gr_peer.rs`.
pub const GR_KEPT_PREFIX: &str = "10.150.0.0/24";
/// See [`GR_KEPT_PREFIX`].
pub const GR_DROPPED_PREFIX: &str = "10.150.1.0/24";

/// In ironbgpd's `session down` line when a lost session leaves stale
/// routes behind (ADR-079). The line's `reason` field says whether a TCP
/// termination or a NOTIFICATION ended the session; this matches either, and
/// is not evidence of which.
const GR_HELPER_LOG: &str = "routes=\"stale_";
/// Logged by ironbgpd when it settles those routes at re-establishment.
const GR_VERDICT_LOG: &str = "peer re-established within GR window (RFC 4724 §4.2)";

/// A container's combined output with ANSI colour codes removed, so that
/// `key=value` log fields can be matched.
///
/// # Panics
///
/// Panics if `docker logs` cannot be run.
#[must_use]
pub fn container_logs_plain(container_id: &str) -> String {
    let output = Command::new("docker")
        .args(["logs", container_id])
        .output()
        .expect("docker logs");
    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let mut plain = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // CSI sequence: skip up to and including its final letter.
            chars.by_ref().find(char::is_ascii_alphabetic);
        } else {
            plain.push(c);
        }
    }
    plain
}

/// Polls until at least `count` lines of `container_id`'s output contain
/// `needle`, and returns the matching lines.
///
/// # Errors
///
/// Returns `Err(String)` with the whole log if `timeout` expires first.
pub async fn wait_for_log_lines(
    container_id: &str,
    needle: &str,
    count: usize,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let logs = container_logs_plain(container_id);
        let lines: Vec<String> = logs
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect();
        if lines.len() >= count {
            return Ok(lines);
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!(
                "timed out after {timeout:?} waiting for {count} line(s) containing \
                 {needle:?}, saw {}\n--- docker logs {container_id} ---\n{logs}",
                lines.len()
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn write_daemon_config_gr_reconnect(peer: Ipv4Addr) -> NamedTempFile {
    // A short connect-retry so the session comes back within the test. No
    // `graceful_restart_time`: ironbgpd is only the Receiving Speaker.
    write_daemon_config_fast_retry(&[(peer, 65001)], 2)
}

fn start_logged_ironbgpd(
    name: &str,
    network: &str,
    ip: Option<&str>,
    config_path: &str,
    grpc_port: u16,
) -> ContainerGuard {
    let mut args = vec![
        "run".to_owned(),
        "--detach".to_owned(),
        format!("--name={name}"),
        format!("--network={network}"),
        "--env=RUST_LOG=info".to_owned(),
        format!("--volume={config_path}:/etc/ironbgpd.toml"),
        format!("--publish={grpc_port}:{IRONBGPD_GRPC_PORT}"),
    ];
    if let Some(ip) = ip {
        args.push(format!("--ip={ip}"));
    }
    args.push(format!("{IRONBGPD_IMAGE}:latest"));
    args.push("/etc/ironbgpd.toml".to_owned());
    let output = Command::new("docker")
        .args(&args)
        .output()
        .expect("docker run ironbgpd");
    assert!(
        output.status.success(),
        "docker run ironbgpd failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ContainerGuard(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn docker_exec(container_id: &str, command: &[&str]) {
    let status = Command::new("docker")
        .arg("exec")
        .arg(container_id)
        .args(command)
        .status()
        .expect("docker exec");
    assert!(status.success(), "docker exec {command:?} failed: {status}");
}

/// ironbgpd and one peer whose TCP session a test can take down and bring
/// back, observed through ironbgpd's `info` log as well as its gRPC API.
///
/// - [`Self::scripted`]: `mock_bgp_gr_peer`, which chooses the second OPEN's
///   Graceful Restart Capability.
/// - [`Self::relayed_gobgp`]: a real GoBGP behind `mock_bgp_gr_peer relay`,
///   which drops the connection while both speakers keep running and logs the
///   capability GoBGP actually sends.
/// - [`Self::restartable_frr`]: a real FRR whose `bgpd` is killed and
///   restarted by `watchfrr`.
pub struct GrReconnectHarness {
    // Containers must drop before the network (declaration order = drop order).
    _containers: Vec<ContainerGuard>,
    _configs: Vec<NamedTempFile>,
    pub client: IronbgpClient,
    /// The address ironbgpd peers with.
    pub peer: Ipv4Addr,
    /// The container that address belongs to: the mock, the relay, or FRR.
    pub peer_id: String,
    /// The BGP speaker; the same as `peer_id` except behind a relay.
    pub speaker_id: String,
    pub ironbgpd_id: String,
    _network: DockerNetwork,
}

impl GrReconnectHarness {
    /// A scripted mock peer running `scenario` (`reconnect-*`).
    ///
    /// # Panics
    ///
    /// Panics if a container fails to start or the session is not established
    /// within 30 s.
    pub async fn scripted(scenario: &str) -> Self {
        let (network, test_id) = Self::network();
        let mock = docker_start_mock_gr_peer(
            &format!("gr-reconnect-mock-{test_id}"),
            network.name(),
            &[scenario],
        );
        wait_container_healthy(&mock.0, Duration::from_secs(30));
        let peer = container_network_ip(&mock.0, network.name());
        let peer_id = mock.0.clone();
        let speaker_id = peer_id.clone();
        Self::start(
            network,
            test_id,
            None,
            vec![mock],
            vec![],
            peer,
            peer_id,
            speaker_id,
        )
        .await
    }

    /// A real GoBGP reached through a relay.
    ///
    /// # Panics
    ///
    /// As [`Self::scripted`].
    pub async fn relayed_gobgp() -> Self {
        let (network, test_id) = Self::network();
        let config = write_gobgp_config_with_restart_time(120);
        let gobgpd = docker_start(
            &format!("gr-reconnect-gobgpd-{test_id}"),
            GOBGPD_IMAGE,
            network.name(),
            None,
            false,
            config.path().to_str().expect("UTF-8 path"),
            "/etc/gobgp/gobgpd.conf",
            None,
            None,
        );
        wait_container_healthy(&gobgpd.0, Duration::from_secs(30));
        let upstream = format!(
            "{}:{GOBGPD_BGP_PORT}",
            container_network_ip(&gobgpd.0, network.name())
        );
        let relay = docker_start_mock_gr_peer(
            &format!("gr-reconnect-relay-{test_id}"),
            network.name(),
            &["relay", &upstream],
        );
        wait_container_healthy(&relay.0, Duration::from_secs(30));
        let peer = container_network_ip(&relay.0, network.name());
        let peer_id = relay.0.clone();
        let speaker_id = gobgpd.0.clone();
        Self::start(
            network,
            test_id,
            None,
            vec![relay, gobgpd],
            vec![config],
            peer,
            peer_id,
            speaker_id,
        )
        .await
    }

    /// A real FRR announcing [`GR_KEPT_PREFIX`] and [`GR_DROPPED_PREFIX`], with
    /// Graceful Restart enabled. `preserve_forwarding` is FRR's
    /// `bgp graceful-restart preserve-fw-state`.
    ///
    /// # Panics
    ///
    /// As [`Self::scripted`].
    pub async fn restartable_frr(preserve_forwarding: bool) -> Self {
        let test_id = alloc_test_id();
        let network = DockerNetwork::create_in(
            format!("ironbgp-gr-reconnect-frr-{test_id}"),
            SubnetPool::INTEROP,
        );
        let frr_ip = frr_peer_ip(network.subnet());
        let ironbgpd_ip = frr_ironbgpd_ip(network.subnet());
        let config = write_frr_config_gr_restart(&ironbgpd_ip, preserve_forwarding);
        let frr = docker_start_with_caps(
            &format!("gr-reconnect-frr-{test_id}"),
            FRR_IMAGE,
            network.name(),
            Some(&frr_ip),
            true,
            true,
            config.path().to_str().expect("UTF-8 path"),
            "/etc/frr/frr.conf",
            None,
            None,
        );
        wait_container_healthy(&frr.0, Duration::from_secs(60));
        let peer = frr_ip.parse().expect("FRR test address");
        let peer_id = frr.0.clone();
        let speaker_id = peer_id.clone();
        Self::start(
            network,
            test_id,
            Some(ironbgpd_ip),
            vec![frr],
            vec![config],
            peer,
            peer_id,
            speaker_id,
        )
        .await
    }

    fn network() -> (DockerNetwork, u32) {
        let test_id = alloc_test_id();
        let network = DockerNetwork::create_in(
            format!("ironbgp-gr-reconnect-test-{test_id}"),
            SubnetPool::TEN,
        );
        (network, test_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn start(
        network: DockerNetwork,
        test_id: u32,
        ironbgpd_ip: Option<String>,
        mut containers: Vec<ContainerGuard>,
        mut configs: Vec<NamedTempFile>,
        peer: Ipv4Addr,
        peer_id: String,
        speaker_id: String,
    ) -> Self {
        let grpc_port = alloc_grpc_port();
        let config = write_daemon_config_gr_reconnect(peer);
        let ironbgpd = start_logged_ironbgpd(
            &format!("ironbgpd-gr-reconnect-{test_id}"),
            network.name(),
            ironbgpd_ip.as_deref(),
            config.path().to_str().expect("UTF-8 path"),
            grpc_port,
        );
        let daemon_id = ironbgpd.0.clone();
        containers.push(ironbgpd);
        configs.push(config);

        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_port}"))
            .expect("IronbgpClient::connect for GrReconnectHarness");
        wait_for_established(&mut client, peer, Duration::from_secs(30))
            .await
            .expect("BGP session did not reach Established within 30 s");

        Self {
            _containers: containers,
            _configs: configs,
            client,
            peer,
            peer_id,
            speaker_id,
            ironbgpd_id: daemon_id,
            _network: network,
        }
    }

    /// Sends one command (`drop`, `resume`, `eor`) to the mock or relay.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails.
    pub fn control(&self, command: &str) {
        docker_exec(
            &self.peer_id,
            &[
                "sh",
                "-c",
                &format!("echo {command} | nc -N 127.0.0.1 1790"),
            ],
        );
    }

    /// Adds a prefix to a relayed GoBGP's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails.
    pub fn gobgp_announce(&self, prefix: &str) {
        docker_exec(
            &self.speaker_id,
            &[
                "gobgp", "global", "rib", "add", prefix, "nexthop", "10.0.0.1",
            ],
        );
    }

    /// Removes a prefix from a relayed GoBGP's RIB.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails.
    pub fn gobgp_withdraw(&self, prefix: &str) {
        docker_exec(&self.speaker_id, &["gobgp", "global", "rib", "del", prefix]);
    }

    /// Removes a `network` statement from FRR's startup configuration without
    /// touching the running one, so nothing is withdrawn on the live session
    /// and a restarted `bgpd` never announces the prefix.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails or the statement is still there.
    pub fn frr_forget_network(&self, prefix: &str) {
        // Written through the existing file: it is a bind mount, which
        // `sed -i` cannot replace.
        docker_exec(
            &self.speaker_id,
            &[
                "sh",
                "-c",
                &format!(
                    "grep -v 'network {prefix}$' /etc/frr/frr.conf > /tmp/frr.conf && \
                     cat /tmp/frr.conf > /etc/frr/frr.conf && \
                     ! grep -q 'network {prefix}$' /etc/frr/frr.conf"
                ),
            ],
        );
    }

    /// Kills FRR's `bgpd` with SIGKILL: no NOTIFICATION, the kernel closes the
    /// connection, and `watchfrr` starts a new `bgpd`.
    ///
    /// # Panics
    ///
    /// Panics if `docker exec` fails.
    pub fn frr_kill_bgpd(&self) {
        docker_exec(&self.speaker_id, &["sh", "-c", "kill -9 $(pidof bgpd)"]);
    }

    /// Waits until ironbgpd has seen the session lost and kept the routes as
    /// stale.
    ///
    /// # Panics
    ///
    /// Panics if that is not logged within 30 s.
    pub async fn wait_for_session_loss(&self) {
        wait_for_log_lines(&self.ironbgpd_id, GR_HELPER_LOG, 1, Duration::from_secs(30))
            .await
            .expect("ironbgpd did not lose the session into GR helper mode");
    }

    /// Waits until the session has been established a second time, and returns
    /// ironbgpd's account of what it did with the stale routes.
    ///
    /// # Panics
    ///
    /// Panics if the session is not re-established within 60 s.
    pub async fn wait_for_reestablishment(&mut self) -> String {
        let verdict = wait_for_log_lines(
            &self.ironbgpd_id,
            GR_VERDICT_LOG,
            1,
            Duration::from_secs(60),
        )
        .await
        .expect("the session was not re-established within the GR window")
        .remove(0);
        wait_for_log_lines(
            &self.ironbgpd_id,
            "session established",
            2,
            Duration::from_secs(10),
        )
        .await
        .expect("ironbgpd did not establish a second session");
        wait_for_established(&mut self.client, self.peer, Duration::from_secs(10))
            .await
            .expect("the second session did not reach Established");
        verdict
    }

    /// How many IPv4 End-of-RIB markers ironbgpd has received.
    #[must_use]
    pub fn end_of_rib_count(&self) -> usize {
        container_logs_plain(&self.ironbgpd_id)
            .matches("received IPv4 End-of-RIB marker")
            .count()
    }
}

fn docker_start_mock_gr_peer(name: &str, network: &str, args: &[&str]) -> ContainerGuard {
    let output = Command::new("docker")
        .args(["run", "--detach", "--name", name, "--network", network])
        .arg(format!("{MOCK_BGP_GR_PEER_IMAGE}:latest"))
        .args(args)
        .output()
        .expect("docker run mock_bgp_gr_peer");
    assert!(
        output.status.success(),
        "docker run {MOCK_BGP_GR_PEER_IMAGE} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ContainerGuard(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// FRR announcing [`GR_KEPT_PREFIX`] and [`GR_DROPPED_PREFIX`] with Graceful
/// Restart enabled and a Restart Time too long to expire during a test.
fn write_frr_config_gr_restart(ironbgpd_ip: &str, preserve_forwarding: bool) -> NamedTempFile {
    let preserve = if preserve_forwarding {
        " bgp graceful-restart preserve-fw-state\n"
    } else {
        ""
    };
    let mut f = NamedTempFile::new().expect("create temp frr GR restart config");
    write!(
        f,
        "
frr defaults traditional

router bgp 65001
 bgp router-id 1.0.0.1
 no bgp ebgp-requires-policy
 no bgp network import-check
 bgp graceful-restart restart-time 120
{preserve} neighbor {ironbgpd_ip} remote-as 65002
 neighbor {ironbgpd_ip} passive
 neighbor {ironbgpd_ip} graceful-restart
 neighbor {ironbgpd_ip} timers 3 9
 !
 address-family ipv4 unicast
  neighbor {ironbgpd_ip} activate
  neighbor {ironbgpd_ip} next-hop-self
  network {GR_KEPT_PREFIX}
  network {GR_DROPPED_PREFIX}
 exit-address-family
exit
"
    )
    .expect("write frr GR restart config");
    f
}

#[cfg(test)]
mod tests {
    use super::{
        daemon_binary, frr_route_otc_from, gobgp_gr_negotiated_for_ipv4_unicast, gobgp_rib_holds,
        target_dir, workspace_root,
    };

    const PREFIX: &str = "192.0.2.0/24";

    /// A failed `docker exec` (container gone, `gobgp` cannot reach `gobgpd`)
    /// prints nothing on stdout. That is not an empty RIB.
    #[test]
    fn a_failed_rib_observation_is_an_error_not_an_absence() {
        let err = gobgp_rib_holds(false, b"", b"Error: No such container: abc", PREFIX)
            .expect_err("a failed exec must not read as withdrawn");
        assert!(err.contains("No such container"), "{err}");
        // Even with output that would otherwise say "absent".
        assert!(gobgp_rib_holds(false, b"{}", b"", PREFIX).is_err());
    }

    #[test]
    fn malformed_rib_output_is_an_error() {
        for stdout in [
            &b""[..],
            b"Network not in table",
            b"[]",
            b"null",
            b"{\"192.0.2",
        ] {
            assert!(
                gobgp_rib_holds(true, stdout, b"", PREFIX).is_err(),
                "{:?}",
                String::from_utf8_lossy(stdout)
            );
        }
    }

    #[test]
    fn a_route_still_present_is_seen() {
        let stdout = br#"{"192.0.2.0/24":[{"nlri":{"prefix":"192.0.2.0/24"}}]}"#;
        assert_eq!(gobgp_rib_holds(true, stdout, b"", PREFIX), Ok(true));
    }

    /// A failed `vtysh` run, or output that is not FRR's object, is an error,
    /// not an absent route; only a successful `{}` is absence.
    #[test]
    fn an_frr_otc_observation_is_absence_only_when_it_succeeds() {
        assert!(frr_route_otc_from(false, b"{}", b"Error: No such container: abc").is_err());
        for stdout in [
            &b""[..],
            b"null",
            b"[]",
            b"% Unknown command",
            br#"{"paths":{}}"#,
        ] {
            assert!(
                frr_route_otc_from(true, stdout, b"").is_err(),
                "{:?}",
                String::from_utf8_lossy(stdout)
            );
        }
        assert_eq!(frr_route_otc_from(true, b"{}\n", b""), Ok(None));
        assert_eq!(
            frr_route_otc_from(true, br#"{"paths":[{"otc":64512},{}]}"#, b""),
            Ok(Some(vec![Some(64512), None]))
        );
    }

    /// The prefix is matched as a whole key, not as a substring.
    #[test]
    fn only_a_successful_observation_without_the_prefix_is_absence() {
        assert_eq!(gobgp_rib_holds(true, b"{}\n", b"", PREFIX), Ok(false));
        let other = br#"{"192.0.2.0/25":[{}],"10.192.0.2/32":[{}]}"#;
        assert_eq!(gobgp_rib_holds(true, other, b"", PREFIX), Ok(false));
    }

    fn neighbor(local: &str, remote: &str) -> String {
        format!(
            r#"{{"conf":{{"peer_asn":65002}},"state":{{"session_state":6,"local_cap":[{local}],"remote_cap":[{remote}]}}}}"#
        )
    }

    const MP: &str = r#"{"Cap":{"MultiProtocol":{"family":{"afi":1,"safi":1}}}}"#;
    const GR_V4: &str = r#"{"Cap":{"GracefulRestart":{"flags":4,"time":30,"tuples":[{"family":{"afi":1,"safi":1}}]}}}"#;
    const GR_V6_ONLY: &str =
        r#"{"Cap":{"GracefulRestart":{"time":30,"tuples":[{"family":{"afi":2,"safi":1}}]}}}"#;

    #[test]
    fn gr_is_negotiated_when_both_sides_advertise_it_for_ipv4_unicast() {
        let json = neighbor(&format!("{MP},{GR_V4}"), &format!("{MP},{GR_V4}"));
        assert_eq!(gobgp_gr_negotiated_for_ipv4_unicast(&json), Ok(()));
    }

    #[test]
    fn gr_is_not_negotiated_without_both_sides_and_the_family() {
        // The neighbor did not advertise it.
        assert!(gobgp_gr_negotiated_for_ipv4_unicast(&neighbor(GR_V4, MP)).is_err());
        // GoBGP did not.
        assert!(gobgp_gr_negotiated_for_ipv4_unicast(&neighbor(MP, GR_V4)).is_err());
        // Not for IPv4 unicast (RFC 4724 §4.2 retains only listed families).
        assert!(gobgp_gr_negotiated_for_ipv4_unicast(&neighbor(GR_V4, GR_V6_ONLY)).is_err());
        // No state, or not JSON at all.
        assert!(gobgp_gr_negotiated_for_ipv4_unicast("{}").is_err());
        assert!(gobgp_gr_negotiated_for_ipv4_unicast("").is_err());
    }

    /// The deadline contract of `wait_for_absent`, which the SIGTERM test
    /// relies on: absence must be seen by the deadline, because a withdrawal
    /// seen later could be RFC 4724 §4.2 ("If the session does not get
    /// re-established within the 'Restart Time' ... the Receiving Speaker MUST
    /// delete all the stale routes") rather than the NOTIFICATION's
    /// immediate termination (RFC 8538 §3.2). GoBGP is replaced by
    /// `sh -c SCRIPT`, given the `exec CONTAINER gobgp ...` arguments, so these
    /// run without Docker and touch no shared state but their own temp dir.
    mod withdrawal_deadline {
        use std::path::Path;
        use std::time::Duration;

        use tokio::time::Instant;

        use super::super::wait_for_absent;

        const PREFIX: &str = "192.0.2.0/24";
        const PRESENT: &str = r#"{"192.0.2.0/24":[{}]}"#;

        async fn wait(script: &str, deadline: Instant) -> Result<(), String> {
            wait_for_absent(
                &["sh", "-c", script, "fake-docker"],
                "gobgpd",
                PREFIX,
                false,
                deadline,
            )
            .await
        }

        /// Prints the RIB with the prefix while `flag` does not exist, and an
        /// empty one once it does.
        fn present_until(flag: &Path) -> String {
            format!(
                "if [ -e '{}' ]; then echo '{{}}'; else echo '{PRESENT}'; fi",
                flag.display()
            )
        }

        /// Creates `flag` at `at`, on a thread of its own, so that it happens
        /// on time even while the test's runtime is busy.
        fn withdraw_at(flag: &Path, at: Instant) -> std::thread::JoinHandle<()> {
            let flag = flag.to_owned();
            let at = at.into_std();
            std::thread::spawn(move || {
                std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
                std::fs::write(flag, b"").unwrap();
            })
        }

        #[tokio::test]
        async fn an_expired_deadline_fails_without_observing() {
            let dir = tempfile::tempdir().unwrap();
            let ran = dir.path().join("ran");
            let script = format!("touch '{}'; echo '{{}}'", ran.display());
            let err = wait(&script, Instant::now() - Duration::from_millis(1))
                .await
                .expect_err("no observation, no evidence of a withdrawal");
            assert!(err.contains("deadline passed before"), "{err}");
            assert!(
                !ran.exists(),
                "an observation was started after the deadline"
            );
        }

        /// The reviewer's reproduction: an observer that answers "absent" only
        /// after the deadline.
        #[tokio::test]
        async fn a_slow_observation_of_absence_is_not_on_time() {
            let start = Instant::now();
            let err = wait("sleep 2; echo '{}'", start + Duration::from_millis(100))
                .await
                .expect_err("absence seen after the deadline is not on time");
            assert!(err.contains("did not finish"), "{err}");
            assert!(
                start.elapsed() < Duration::from_millis(1500),
                "the run was not cut off"
            );
        }

        #[tokio::test]
        async fn a_route_that_goes_only_after_the_deadline_is_a_failure() {
            let dir = tempfile::tempdir().unwrap();
            let flag = dir.path().join("withdrawn");
            let start = Instant::now();
            let deadline = start + Duration::from_millis(800);
            let withdraw = withdraw_at(&flag, deadline + Duration::from_millis(200));
            // Each observation takes 300 ms, so one may be under way when the
            // deadline passes and see the route gone only afterwards.
            let script = format!("sleep 0.3; {}", present_until(&flag));
            let err = wait(&script, deadline)
                .await
                .expect_err("the route was still there at the deadline");
            assert!(
                err.contains("still in GoBGP's global RIB at the deadline"),
                "{err}"
            );
            withdraw.join().unwrap();
        }

        #[tokio::test]
        async fn absence_seen_before_the_deadline_is_success() {
            assert_eq!(
                wait("echo '{}'", Instant::now() + Duration::from_secs(10)).await,
                Ok(())
            );

            // Present at first, gone well before the deadline.
            let dir = tempfile::tempdir().unwrap();
            let flag = dir.path().join("withdrawn");
            let withdraw = withdraw_at(&flag, Instant::now() + Duration::from_millis(300));
            assert_eq!(
                wait(
                    &present_until(&flag),
                    Instant::now() + Duration::from_secs(10)
                )
                .await,
                Ok(())
            );
            withdraw.join().unwrap();
        }

        /// An observer that never answers is killed and reaped at the
        /// deadline, and the wait fails then rather than blocking.
        #[tokio::test]
        async fn a_hung_observer_is_killed_at_the_deadline() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pid");
            let script = format!("echo $$ > '{}'; exec sleep 30", pid_file.display());
            let start = Instant::now();
            let err = wait(&script, start + Duration::from_millis(500))
                .await
                .expect_err("a hung observer is no observation");
            assert!(err.contains("killed"), "{err}");
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "{:?}",
                start.elapsed()
            );
            let pid = std::fs::read_to_string(&pid_file).unwrap();
            if cfg!(target_os = "linux") {
                assert!(
                    !Path::new("/proc").join(pid.trim()).exists(),
                    "the observer process {} is still there",
                    pid.trim()
                );
            }
        }

        #[tokio::test]
        async fn a_failed_observation_is_an_error() {
            let err = wait(
                "echo 'No such container' >&2; exit 1",
                Instant::now() + Duration::from_secs(10),
            )
            .await
            .expect_err("a failed exec is not a withdrawal");
            assert!(err.contains("No such container"), "{err}");
        }
    }

    /// `workspace_root()` resolves two levels above `env!("CARGO_MANIFEST_DIR")`, which
    /// must be the directory that owns the workspace `Cargo.toml`.
    #[test]
    fn workspace_root_contains_cargo_toml() {
        let root = workspace_root();
        assert!(
            root.join("Cargo.toml").exists(),
            "workspace root must contain Cargo.toml — got {root:?}"
        );
    }

    /// `target_dir()` returns a `PathBuf` whose last component is `target`
    /// when `CARGO_TARGET_DIR` is not set (the standard `cargo test` env).
    #[test]
    fn target_dir_has_target_component() {
        // In a normal `cargo test` run CARGO_TARGET_DIR is unset, so the
        // map_or_else Err-branch fires — covering the default path.
        // If CARGO_TARGET_DIR happens to be set, the Ok-branch fires instead;
        // either way the function executes and its lines are covered.
        let dir = target_dir();
        let has_target = dir.components().any(|c| c.as_os_str() == "target");
        let has_override = std::env::var("CARGO_TARGET_DIR").is_ok();
        assert!(
            has_target || has_override,
            "target_dir must contain a 'target' component unless overridden — got {dir:?}"
        );
    }

    /// `daemon_binary()` always appends `debug/ironbgpd` to `target_dir()`.
    #[test]
    fn daemon_binary_ends_with_debug_ironbgpd() {
        let bin = daemon_binary();
        assert!(
            bin.ends_with("debug/ironbgpd"),
            "daemon_binary must end with debug/ironbgpd — got {bin:?}"
        );
    }
}
