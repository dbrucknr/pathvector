//! Receiving routers for the next hop of a route given to `OriginateRoute`
//! (#280): one ironbgpd and up to three FRR or three BIRD routers on one
//! network, each router asked for the `NEXT_HOP` it stored.
//!
//! | Host | Role | AS | ironbgpd's session settings |
//! |------|------|----|--------------------------------|
//! | `0x20` | ironbgpd | 64512 | `local_ipv6` is this address (IPv6) |
//! | `0x10` | [preserving](NextHopHarness::preserving) | 64601 | `originated_next_hop_v4`/`_v6 = "preserve"`, export accepted |
//! | `0x11` | [rewriting](NextHopHarness::rewriting) | 64602 | the default rewrite; export per [`Admission`] |
//! | `0x12` | [late](NextHopHarness::late) | 64603 | none until [`NextHopHarness::add_late_peer`] |
//! | `0x30` | nothing | | the third-party next hop the tests request |
//!
//! Host numbers are in the network's subnet: an IPv4 one
//! ([`SubnetPool::INTEROP`], so `.16`, `.17`, ...) for [`Family::V4`], an IPv6
//! one ([`SubnetPool::ULA`], `::10`, `::11`, ...) for [`Family::V6`]. Each
//! session runs over the transport of its family and carries only that
//! family's unicast routes. Every router is a one-hop eBGP peer that shares the
//! subnet with ironbgpd and with `0x30`, the setting of RFC 4271 §5.1.3's
//! "third party" next hop.
//!
//! Every router logs each route it receives, so a test can ask both what a
//! router holds now ([`Receiver::received`]) and whether it was ever sent a
//! prefix at all ([`Receiver::ever_received`]).
//!
//! Each image is resolved by [`crate::images`]: ironbgpd runs from
//! [`IRONBGPD_IMAGE`], or from the image named by [`DAEMON_IMAGE_VARIABLE`],
//! so that a recorded run can name the exact image it used while other runs
//! rebuild the shared tag.

use std::{
    io::Write as _,
    net::{IpAddr, Ipv6Addr},
    process::Command,
    time::Duration,
};

use ironbgp_client::{
    DaemonClient as _, IronbgpClient,
    error::ClientError,
    types::{
        AddPeerParams, AdvertisedNextHop, NextHopRequirement, Origin, OriginateRouteParams,
        OriginatedNextHop, Route,
    },
};
use tempfile::NamedTempFile;

use crate::{
    BIRD_IMAGE, ContainerGuard, DockerNetwork, FRR_IMAGE, IRONBGPD_GRPC_PORT, IRONBGPD_IMAGE,
    MANAGEMENT_OVER_MAPPED_PORT, Subnet, SubnetPool, alloc_grpc_port, alloc_test_id,
    image_reference, wait_container_healthy, wait_for_established,
};

/// Names the ironbgpd image (`name` or `name:tag`) to run instead of
/// [`IRONBGPD_IMAGE`].
pub const DAEMON_IMAGE_VARIABLE: &str = "IRONBGP_E2E_DAEMON_IMAGE";

/// ironbgpd's AS.
pub const DAEMON_AS: u32 = 64512;

const DAEMON_HOST: u8 = 0x20;
const PRESERVING_HOST: u8 = 0x10;
const REWRITING_HOST: u8 = 0x11;
const LATE_HOST: u8 = 0x12;
const UNASSIGNED_HOST: u8 = 0x30;

/// How long a route may take to reach a router.
pub const ARRIVAL: Duration = Duration::from_secs(20);

/// The receiving implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverKind {
    /// FRRouting, from [`FRR_IMAGE`].
    Frr,
    /// BIRD, from [`BIRD_IMAGE`].
    Bird,
}

/// The address family of the sessions and of the routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn pool(self) -> SubnetPool {
        match self {
            Self::V4 => SubnetPool::INTEROP,
            Self::V6 => SubnetPool::ULA,
        }
    }

    fn host(self, subnet: Subnet, n: u8) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(subnet.host(n)),
            Self::V6 => IpAddr::V6(subnet.host_v6(u16::from(n))),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

/// Whether ironbgpd's export policy toward the rewriting router admits
/// routes when the harness starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// `export_default = "accept"`.
    Accept,
    /// `export_default = "reject"`, until [`NextHopHarness::admit_rewriting_peer`].
    Reject,
}

/// What a router stored as the route's next hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// The `NEXT_HOP`, or for IPv6 the global address of the `MP_REACH_NLRI`
    /// next hop (RFC 2545 §3).
    pub next_hop: IpAddr,
    /// The link-local address that RFC 2545 §3 lets follow the global one.
    pub link_local: Option<Ipv6Addr>,
}

/// One receiving router.
pub struct Receiver {
    _container: ContainerGuard,
    _config: NamedTempFile,
    /// Its container.
    pub id: String,
    /// Its address on the network: its end of the session.
    pub address: IpAddr,
    /// Its AS.
    pub asn: u32,
    kind: ReceiverKind,
    family: Family,
}

impl Receiver {
    fn start(
        kind: ReceiverKind,
        family: Family,
        network: &DockerNetwork,
        name: &str,
        address: IpAddr,
        asn: u32,
        daemon: IpAddr,
    ) -> Self {
        let config = match kind {
            ReceiverKind::Frr => frr_config(family, asn, address, daemon),
            ReceiverKind::Bird => bird_config(family, asn, address, daemon),
        };
        let (image, mount_at, privileged) = match kind {
            // bgpd needs CAP_SYS_ADMIN for netlink (see FrrHarness).
            ReceiverKind::Frr => (FRR_IMAGE, "/etc/frr/frr.conf", true),
            ReceiverKind::Bird => (BIRD_IMAGE, "/etc/bird/bird.conf", false),
        };
        let container = run(&RunSpec {
            name,
            image: &image_reference(image),
            network,
            address,
            privileged,
            config: &config,
            mount_at,
            publish: None,
            argument: None,
            log: false,
        });
        wait_container_healthy(&container.0, Duration::from_secs(60));
        if family == Family::V6 {
            wait_for_link_local(&container.0);
        }
        Self {
            id: container.0.clone(),
            _container: container,
            _config: config,
            address,
            asn,
            kind,
            family,
        }
    }

    /// The route for `prefix` that this router holds from ironbgpd, if any.
    ///
    /// # Panics
    ///
    /// If the router cannot be asked, or it holds the route without a next
    /// hop, or from more than one path.
    #[must_use]
    pub fn received(&self, prefix: &str) -> Option<Received> {
        match self.kind {
            ReceiverKind::Frr => self.frr_received(prefix),
            ReceiverKind::Bird => self.bird_received(prefix),
        }
    }

    fn frr_received(&self, prefix: &str) -> Option<Received> {
        let command = format!("show bgp {} unicast {prefix} json", self.family.name());
        let text = exec(&self.id, &["vtysh", "-c", &command]);
        let json: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("`{command}` is not JSON ({e}):\n{text}"));
        let paths = json.get("paths").and_then(serde_json::Value::as_array)?;
        let [path] = paths.as_slice() else {
            panic!("{prefix}: expected one path from ironbgpd, FRR has:\n{text}");
        };
        let mut next_hop = None;
        let mut link_local = None;
        for entry in path["nexthops"].as_array().into_iter().flatten() {
            let address: IpAddr = entry["ip"]
                .as_str()
                .and_then(|ip| ip.parse().ok())
                .unwrap_or_else(|| panic!("{prefix}: unreadable next hop in:\n{text}"));
            match (entry["scope"].as_str(), address) {
                (Some("link-local"), IpAddr::V6(v6)) => link_local = Some(v6),
                _ if next_hop.is_none() => next_hop = Some(address),
                _ => panic!("{prefix}: more than one global next hop in:\n{text}"),
            }
        }
        let next_hop = next_hop.unwrap_or_else(|| panic!("{prefix}: no next hop in:\n{text}"));
        Some(Received {
            next_hop,
            link_local,
        })
    }

    fn bird_received(&self, prefix: &str) -> Option<Received> {
        let text = exec(
            &self.id,
            &[
                "birdc", "show", "route", prefix, "protocol", "ironbgpd", "all",
            ],
        );
        if text.contains("Network not found") {
            return None;
        }
        assert!(
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(prefix)),
            "{prefix}: unexpected birdc output:\n{text}"
        );
        // `bgp_next_hop: <global> [<link-local>]` (BIRD 3) or `BGP.next_hop:`
        // (BIRD 2).
        let line = text
            .lines()
            .map(str::trim)
            .find_map(|line| {
                line.strip_prefix("bgp_next_hop:")
                    .or_else(|| line.strip_prefix("BGP.next_hop:"))
            })
            .unwrap_or_else(|| panic!("{prefix}: no next hop in:\n{text}"));
        let mut addresses = line.split_whitespace().map(|word| {
            word.parse::<IpAddr>()
                .unwrap_or_else(|_| panic!("{prefix}: unreadable next hop {word:?} in:\n{text}"))
        });
        let next_hop = addresses
            .next()
            .unwrap_or_else(|| panic!("{prefix}: empty next hop in:\n{text}"));
        let link_local = addresses.next().map(|address| match address {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(_) => panic!("{prefix}: IPv4 second next hop in:\n{text}"),
        });
        assert!(
            addresses.next().is_none(),
            "{prefix}: too many next hops:\n{text}"
        );
        Some(Received {
            next_hop,
            link_local,
        })
    }

    /// Polls until this router holds a route for `prefix`, and returns it.
    ///
    /// # Panics
    ///
    /// If it does not within [`ARRIVAL`].
    pub async fn wait_received(&self, prefix: &str) -> Received {
        let deadline = tokio::time::Instant::now() + ARRIVAL;
        loop {
            if let Some(received) = self.received(prefix) {
                return received;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{prefix} did not reach {} within {ARRIVAL:?}",
                self.address
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Whether this router's log records receiving anything for `prefix`.
    ///
    /// FRR logs each prefix of each UPDATE it receives (`debug bgp updates
    /// in`), and BIRD each route its BGP protocol imports (`debug { routes }`).
    /// Withdrawals count too, so a route that was sent and then withdrawn is
    /// still found.
    ///
    /// # Panics
    ///
    /// If `docker logs` fails.
    #[must_use]
    pub fn ever_received(&self, prefix: &str) -> bool {
        let output = Command::new("docker")
            .args(["logs", &self.id])
            .output()
            .expect("docker logs");
        assert!(output.status.success(), "docker logs {} failed", self.id);
        [output.stdout, output.stderr].iter().any(|stream| {
            String::from_utf8_lossy(stream).lines().any(|line| {
                line.split(|c: char| c.is_whitespace() || c == ',')
                    .any(|word| word == prefix)
            })
        })
    }
}

/// ironbgpd with its receiving routers; see the module documentation.
pub struct NextHopHarness {
    // Containers drop before the network.
    _daemon: ContainerGuard,
    _daemon_config: NamedTempFile,
    /// Set to `originated_next_hop_v4`/`_v6 = "preserve"`.
    pub preserving: Receiver,
    /// Left at the default rewrite.
    pub rewriting: Receiver,
    /// Running, but not a peer of ironbgpd until
    /// [`add_late_peer`](Self::add_late_peer); `None` unless asked for.
    pub late: Option<Receiver>,
    pub client: IronbgpClient,
    /// ironbgpd's container.
    pub daemon_id: String,
    /// ironbgpd's address on the network: its end of every session, and
    /// for IPv6 also its `local_ipv6`.
    pub daemon: IpAddr,
    /// An address on the network that nothing has.
    pub unassigned: IpAddr,
    /// The image ironbgpd runs from.
    pub daemon_image: String,
    pub family: Family,
    _network: DockerNetwork,
}

impl NextHopHarness {
    /// Starts the routers, then ironbgpd, and waits for its sessions with
    /// the preserving and rewriting routers.
    ///
    /// # Panics
    ///
    /// If Docker or an image is missing, or a session does not establish.
    pub async fn start(
        kind: ReceiverKind,
        family: Family,
        rewriting: Admission,
        with_late_router: bool,
    ) -> Self {
        let test_id = alloc_test_id();
        let network_name = format!("ironbgp-next-hop-{test_id}");
        let network = DockerNetwork::create_in(network_name, family.pool());
        let subnet = network.subnet();
        let daemon = family.host(subnet, DAEMON_HOST);
        let receiver = |role: &str, host: u8, asn: u32| {
            Receiver::start(
                kind,
                family,
                &network,
                &format!("next-hop-{role}-{test_id}"),
                family.host(subnet, host),
                asn,
                daemon,
            )
        };
        let preserving = receiver("preserving", PRESERVING_HOST, 64601);
        let rewriting_router = receiver("rewriting", REWRITING_HOST, 64602);
        let late = with_late_router.then(|| receiver("late", LATE_HOST, 64603));

        let config = daemon_config(family, daemon, &preserving, &rewriting_router, rewriting);
        let grpc_port = alloc_grpc_port();
        let daemon_image = image_reference(IRONBGPD_IMAGE);
        let container = run(&RunSpec {
            name: &format!("ironbgpd-next-hop-{test_id}"),
            image: &daemon_image,
            network: &network,
            address: daemon,
            privileged: false,
            config: &config,
            mount_at: "/etc/ironbgpd.toml",
            publish: Some(grpc_port),
            argument: Some("/etc/ironbgpd.toml"),
            log: true,
        });
        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{grpc_port}"))
            .expect("IronbgpClient::connect");
        for router in [&preserving, &rewriting_router] {
            if let Err(e) =
                wait_for_established(&mut client, router.address, Duration::from_secs(30)).await
            {
                panic!(
                    "{e}\nironbgpd's log:\n{}\nthe router's log:\n{}",
                    crate::container_logs_plain(&container.0),
                    crate::container_logs_plain(&router.id),
                );
            }
        }
        Self {
            daemon_id: container.0.clone(),
            _daemon: container,
            _daemon_config: config,
            preserving,
            rewriting: rewriting_router,
            late,
            client,
            daemon,
            unassigned: family.host(subnet, UNASSIGNED_HOST),
            daemon_image,
            family,
            _network: network,
        }
    }

    /// Originates `prefix` with `next_hop`.
    ///
    /// # Errors
    ///
    /// As [`IronbgpClient::originate_route`].
    pub async fn originate(
        &mut self,
        prefix: &str,
        next_hop: IpAddr,
        requirement: NextHopRequirement,
    ) -> Result<Vec<AdvertisedNextHop>, ClientError> {
        self.client
            .originate_route(OriginateRouteParams {
                prefix: prefix.to_owned(),
                next_hop: next_hop.to_string(),
                origin: Origin::Igp,
                communities: vec![],
                large_communities: vec![],
                extended_communities: vec![],
                local_pref: None,
                med: None,
                next_hop_requirement: requirement,
            })
            .await
    }

    /// `prefix` as `ListOriginatedRoutes` lists it, if it does.
    ///
    /// # Panics
    ///
    /// If the call fails.
    pub async fn listed(&mut self, prefix: &str) -> Option<Route> {
        self.client
            .list_originated_routes()
            .await
            .expect("list_originated_routes")
            .into_iter()
            .find(|route| route.prefix == prefix)
    }

    /// Sets ironbgpd's export default toward the rewriting router to
    /// accept, which re-evaluates every route for it.
    ///
    /// # Panics
    ///
    /// If the call fails.
    pub async fn admit_rewriting_peer(&mut self) {
        self.client
            .set_export_default(&self.rewriting.address.to_string(), true)
            .await
            .expect("set_export_default");
    }

    /// Adds the late router as a peer with the default rewrite and an
    /// accepting export policy, and waits for its session.
    ///
    /// # Panics
    ///
    /// If the harness has no late router, or the call fails, or the session
    /// does not establish.
    pub async fn add_late_peer(&mut self) {
        let late = self.late.as_ref().expect("started without a late router");
        let (address, asn) = (late.address, late.asn);
        self.client
            .add_peer(AddPeerParams {
                address,
                remote_as: asn,
                port: None,
                import_default: Some(false),
                export_default: Some(true),
                md5_password: None,
                originated_next_hop_v4: OriginatedNextHop::Rewrite,
                originated_next_hop_v6: OriginatedNextHop::Rewrite,
            })
            .await
            .expect("add_peer");
        wait_for_established(&mut self.client, address, Duration::from_secs(30))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

/// Whether `error` is a `FAILED_PRECONDITION` status.
#[must_use]
pub fn is_failed_precondition(error: &ClientError) -> bool {
    matches!(error, ClientError::Rpc(status) if status.code() == tonic::Code::FailedPrecondition)
}

fn router_id(address: IpAddr) -> String {
    // A BGP Identifier is any four octets; the last one of the address keeps
    // them apart.
    let last = match address {
        IpAddr::V4(v4) => v4.octets()[3],
        IpAddr::V6(v6) => v6.octets()[15],
    };
    format!("192.0.2.{last}")
}

fn frr_config(family: Family, asn: u32, address: IpAddr, daemon: IpAddr) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create FRR config");
    let router_id = router_id(address);
    let afi = family.name();
    write!(
        f,
        "frr defaults traditional
log stdout debugging
debug bgp updates in
router bgp {asn}
 bgp router-id {router_id}
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 neighbor {daemon} remote-as {DAEMON_AS}
 neighbor {daemon} passive
 address-family {afi} unicast
  neighbor {daemon} activate
 exit-address-family
exit
"
    )
    .expect("write FRR config");
    f
}

fn bird_config(family: Family, asn: u32, address: IpAddr, daemon: IpAddr) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create BIRD config");
    let router_id = router_id(address);
    let channel = family.name();
    write!(
        f,
        "log stderr all;
router id {router_id};
protocol device {{}}
protocol bgp ironbgpd {{
    local as {asn};
    neighbor {daemon} as {DAEMON_AS};
    passive;
    debug {{ routes }};
    {channel} {{ import all; export none; }};
}}
"
    )
    .expect("write BIRD config");
    f
}

fn daemon_config(
    family: Family,
    daemon: IpAddr,
    preserving: &Receiver,
    rewriting: &Receiver,
    admission: Admission,
) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("create ironbgpd config");
    let local_ipv6 = match daemon {
        IpAddr::V6(v6) => format!("local_ipv6 = \"{v6}\""),
        IpAddr::V4(_) => String::new(),
    };
    let setting = match family {
        Family::V4 => "originated_next_hop_v4",
        Family::V6 => "originated_next_hop_v6",
    };
    let rewriting_export = match admission {
        Admission::Accept => "accept",
        Admission::Reject => "reject",
    };
    write!(
        f,
        r#"
[daemon]
local_as  = {DAEMON_AS}
bgp_id    = "192.0.2.254"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
{MANAGEMENT_OVER_MAPPED_PORT}
{local_ipv6}

[[peers]]
address        = "{preserving_address}"
remote_as      = {preserving_as}
import_default = "reject"
export_default = "accept"
{setting} = "preserve"

[[peers]]
address        = "{rewriting_address}"
remote_as      = {rewriting_as}
import_default = "reject"
export_default = "{rewriting_export}"
"#,
        preserving_address = preserving.address,
        preserving_as = preserving.asn,
        rewriting_address = rewriting.address,
        rewriting_as = rewriting.asn,
    )
    .expect("write ironbgpd config");
    f
}

struct RunSpec<'a> {
    name: &'a str,
    image: &'a str,
    network: &'a DockerNetwork,
    address: IpAddr,
    privileged: bool,
    config: &'a NamedTempFile,
    mount_at: &'a str,
    publish: Option<u16>,
    argument: Option<&'a str>,
    log: bool,
}

/// `docker run`s a container at a fixed address of either family.
fn run(spec: &RunSpec<'_>) -> ContainerGuard {
    let config = spec.config.path().to_str().expect("UTF-8 config path");
    let mut args = vec![
        "run".to_owned(),
        "--detach".to_owned(),
        format!("--name={}", spec.name),
        format!("--network={}", spec.network.name()),
        match spec.address {
            IpAddr::V4(v4) => format!("--ip={v4}"),
            IpAddr::V6(v6) => format!("--ip6={v6}"),
        },
        format!("--volume={config}:{}", spec.mount_at),
    ];
    if spec.privileged {
        args.push("--privileged".to_owned());
    }
    if spec.log {
        args.push("--env=RUST_LOG=info".to_owned());
    }
    if let Some(port) = spec.publish {
        args.push(format!("--publish={port}:{IRONBGPD_GRPC_PORT}"));
    }
    args.push(spec.image.to_owned());
    args.extend(spec.argument.map(str::to_owned));
    let output = Command::new("docker")
        .args(&args)
        .output()
        .expect("docker run");
    assert!(
        output.status.success(),
        "docker run {} failed: {}",
        spec.image,
        String::from_utf8_lossy(&output.stderr)
    );
    ContainerGuard(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Waits until `container`'s `eth0` has an IPv6 link-local address and no
/// address still in duplicate address detection.
///
/// FRR refuses an IPv6 session that arrives before its interface has a
/// link-local address ("does not have a v6 LL address ... resetting
/// connection"), and ironbgpd then dials again only after its ConnectRetry
/// time, 120 s by default. Without this wait, 5 of 8 runs of the IPv6 tests
/// had one such FRR session.
///
/// # Panics
///
/// If that does not happen within 10 s.
fn wait_for_link_local(container: &str) {
    const TENTATIVE: u32 = 0x40; // IFA_F_TENTATIVE
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        // `address index prefix-length scope flags name`, hexadecimal.
        let table = exec(container, &["cat", "/proc/net/if_inet6"]);
        let eth0: Vec<(&str, u32)> = table
            .lines()
            .filter_map(
                |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                    [_, _, _, scope, flags, "eth0"] => {
                        Some((scope, u32::from_str_radix(flags, 16).ok()?))
                    }
                    _ => None,
                },
            )
            .collect();
        if eth0.iter().any(|&(scope, _)| scope == "20")
            && eth0.iter().all(|&(_, flags)| flags & TENTATIVE == 0)
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{container}: eth0 has no usable link-local address:\n{table}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Runs `args` in `container` and returns its standard output.
fn exec(container: &str, args: &[&str]) -> String {
    let output = Command::new("docker")
        .arg("exec")
        .arg(container)
        .args(args)
        .output()
        .expect("docker exec");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success() || stdout.contains("Network not found"),
        "{args:?} failed in {container}: {}{stdout}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}
