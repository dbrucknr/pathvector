//! Issue #461: a request the daemon applies gets a response that a client with
//! gRPC's default limits can read, and a request it refuses for its size
//! changes nothing.
//!
//! `OriginateRoutes` used to answer each route with what every peer had for
//! it, so its response grew with routes times peers, and was built after the
//! batch was committed. A client then saw an error for a batch that had been
//! applied. The invariant here is ENGINEERING_PRINCIPLES.md's "a response must
//! fit within the limits of the requests it answers": whatever happened to a
//! batch is read back separately (`ListOriginatedRoutes`) and must match what
//! the response said.
//!
//! These tests talk to the daemon with tonic's generic client and a codec that
//! passes bytes through, so that what is sent and received is measured in
//! bytes, with tonic's default receive limit, and the messages are encoded
//! here from the field numbers in `management.proto`, not by the daemon's own
//! types.
//!
//! The peers are at 127.0.0.31 and up, which Linux has on loopback. macOS has
//! only 127.0.0.1 until the others are added (`sudo ifconfig lo0 alias
//! 127.0.0.31 up`, and so on).

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use common::*;
use ironbgp_client::{DaemonClient as _, types::SessionState};
use prost::Message as _;
use prost::bytes::{Buf as _, BufMut as _};
use tokio::net::TcpListener;

/// The largest message a tonic client or server receives unless told
/// otherwise (tonic 0.14 `codec::DEFAULT_MAX_RECV_MESSAGE_SIZE`), which other
/// gRPC implementations share: the limit of a client that changed nothing.
const DEFAULT_LIMIT: usize = 4 * 1024 * 1024;

const ORIGINATE_ROUTES: &str = "/ironbgp.v1.OriginationService/OriginateRoutes";

// ── The messages, from management.proto ─────────────────────────────────────

/// `OriginateRouteRequest`, the fields these tests set.
#[derive(Clone, PartialEq, prost::Message)]
struct Entry {
    #[prost(string, tag = "1")]
    prefix: String,
    #[prost(string, tag = "2")]
    next_hop: String,
    #[prost(uint32, repeated, tag = "4")]
    communities: Vec<u32>,
    #[prost(uint32, optional, tag = "7")]
    local_pref: Option<u32>,
    #[prost(uint32, optional, tag = "8")]
    med: Option<u32>,
}

/// `OriginateRoutesRequest`.
#[derive(Clone, PartialEq, prost::Message)]
struct Batch {
    #[prost(message, repeated, tag = "1")]
    routes: Vec<Entry>,
}

/// `OriginateRoutesResponse`, the field these tests read.
#[derive(Clone, PartialEq, prost::Message)]
struct Outcome {
    #[prost(uint32, tag = "1")]
    count: u32,
}

/// The `i`th distinct /32 from 10.0.0.0, with a next hop the peers are sent
/// as it is (`originated_next_hop_v4 = "preserve"`).
fn entry(i: u32) -> Entry {
    Entry {
        prefix: format!("{}/32", Ipv4Addr::from(0x0a00_0000 + i)),
        next_hop: "192.0.2.1".to_owned(),
        ..Entry::default()
    }
}

/// `n` distinct routes.
fn batch_of(n: u32) -> Batch {
    Batch {
        routes: (0..n).map(entry).collect(),
    }
}

/// Absent, or a varint of 1 to 5 bytes; a present field adds its tag too.
const OPTIONAL: [Option<u32>; 6] = [
    None,
    Some(1),
    Some(200),
    Some(20_000),
    Some(3_000_000),
    Some(300_000_000),
];

/// A batch of distinct routes that encodes to exactly `target` bytes.
///
/// Minimal entries fill all but the last few bytes; the last entry is grown to
/// the exact size with communities (5 bytes each) and a MED and LOCAL_PREF of
/// 0 to 6 encoded bytes.
fn batch_of_size(target: usize) -> Batch {
    let field = |e: &Entry| prost::encoding::message::encoded_len(1, e);
    let mut routes = Vec::new();
    let mut size = 0;
    let mut i = 0;
    loop {
        let next = entry(i);
        if size + field(&next) + 64 > target {
            break;
        }
        size += field(&next);
        routes.push(next);
        i += 1;
    }
    let last = (0..16)
        .flat_map(|k| {
            OPTIONAL.into_iter().flat_map(move |med| {
                OPTIONAL.into_iter().map(move |local_pref| Entry {
                    // 64496 is a documentation AS (RFC 5398); 5 bytes as a varint.
                    communities: vec![(64_496 << 16) | 1; k],
                    med,
                    local_pref,
                    ..entry(i)
                })
            })
        })
        .find(|last| size + field(last) == target)
        .expect("some last entry makes the batch exactly the target size");
    routes.push(last);
    let batch = Batch { routes };
    assert_eq!(batch.encoded_len(), target);
    batch
}

/// What an `OriginateRoutesResponse` with `count` and EPHEMERAL persistence,
/// and nothing else, encodes to: field 1 `count`, field 2 `persistence`
/// (`PERSISTENCE_EPHEMERAL` = 1).
fn constant_response(count: u32) -> Vec<u8> {
    let mut bytes = vec![0x08];
    prost::encoding::encode_varint(u64::from(count), &mut bytes);
    bytes.extend([0x10, 0x01]);
    bytes
}

// ── A client that measures bytes ────────────────────────────────────────────

/// A codec that sends and receives messages as the bytes they are.
#[derive(Clone, Copy, Default)]
struct Raw;

impl tonic::codec::Codec for Raw {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = Raw;
    type Decoder = Raw;
    fn encoder(&mut self) -> Raw {
        Raw
    }
    fn decoder(&mut self) -> Raw {
        Raw
    }
}

impl tonic::codec::Encoder for Raw {
    type Item = Vec<u8>;
    type Error = tonic::Status;
    fn encode(
        &mut self,
        item: Vec<u8>,
        dst: &mut tonic::codec::EncodeBuf<'_>,
    ) -> Result<(), tonic::Status> {
        dst.put_slice(&item);
        Ok(())
    }
}

impl tonic::codec::Decoder for Raw {
    type Item = Vec<u8>;
    type Error = tonic::Status;
    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> Result<Option<Vec<u8>>, tonic::Status> {
        let mut bytes = vec![0; src.remaining()];
        src.copy_to_slice(&mut bytes);
        Ok(Some(bytes))
    }
}

/// Sends `request` as it is to `method`, with tonic's default limits: the
/// response is received only if it is at most [`DEFAULT_LIMIT`].
async fn call(
    daemon: &Daemon,
    method: &'static str,
    request: Vec<u8>,
) -> Result<Vec<u8>, tonic::Status> {
    let channel =
        tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", daemon.grpc_port))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    grpc.unary(
        tonic::Request::new(request),
        http::uri::PathAndQuery::from_static(method),
        Raw,
    )
    .await
    .map(tonic::Response::into_inner)
}

// ── Peers ───────────────────────────────────────────────────────────────────

fn peer_address(i: usize) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, 31 + u8::try_from(i).unwrap())
}

/// `n` external peers, each at its own loopback address, sent originated
/// routes with the next hop they were given.
async fn bind_peers(n: usize) -> Vec<FakePeer> {
    let mut peers = Vec::new();
    for i in 0..n {
        let address = peer_address(i);
        let listener = TcpListener::bind((address, 0)).await.unwrap_or_else(|e| {
            panic!(
                "cannot listen on {address}: {e}\n\
                 On macOS add it first: sudo ifconfig lo0 alias {address} up"
            )
        });
        peers.push(FakePeer(std::sync::Arc::new(listener)));
    }
    peers
}

/// Starts a daemon with `peers`, establishes every session, and keeps reading
/// them so that nothing the daemon sends waits on a peer.
async fn daemon_with(peers: &[FakePeer]) -> (Site, Daemon) {
    daemon_with_store(peers, false).await
}

/// [`daemon_with`], and with `store`, `forwarding_state_after_crash` on, with
/// the settings validation asks for (ADR-073): every change is also written
/// to the originated-route store. Its sessions are held until
/// `CompleteReplay`, which is sent here with nothing originated.
async fn daemon_with_store(peers: &[FakePeer], store: bool) -> (Site, Daemon) {
    let tables: String = peers
        .iter()
        .map(|p| p.table("export_default = \"accept\"\noriginated_next_hop_v4 = \"preserve\""))
        .collect();
    let mut site = Site::new(tables);
    site.choose_metrics_port = true;
    if store {
        site.graceful_restart_time = 300;
        site.daemon_lines.push_str(
            "replay_timeout = 60\nfib_install = false\nshutdown_mode = \"retain\"\n\
                             forwarding_state_after_crash = true\n",
        );
    }
    let mut daemon = site.start().await;
    if store {
        let (instance, _) = daemon.originated().await;
        daemon.client.complete_replay(&instance).await.unwrap();
    }
    for peer in peers {
        let session = peer.accept().await;
        tokio::spawn(async move {
            use futures::StreamExt as _;
            // The whole session, not only its reader: dropping the writer
            // would close the peer's side of the connection.
            let mut session = session;
            while let Some(Ok(_)) = session.reader.next().await {}
        });
    }
    let want: Vec<IpAddr> = (0..peers.len()).map(|i| peer_address(i).into()).collect();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let established: Vec<IpAddr> = daemon
            .client
            .list_peers()
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.session_state == SessionState::Established)
            .map(|p| p.address)
            .collect();
        if want.iter().all(|a| established.contains(a)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not every session came up: {established:?}\n{}",
            daemon.log_text()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (site, daemon)
}

/// The originated routes, read back with a separate, paged request.
async fn originated(daemon: &mut Daemon) -> Vec<ironbgp_client::types::Route> {
    daemon.client.originated_routes().await.unwrap().routes
}

/// The daemon's `/metrics` page.
async fn metrics_text(daemon: &Daemon) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", daemon.metrics_port))
        .await
        .unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut text = String::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_string(&mut text))
        .await
        .unwrap()
        .unwrap();
    text
}

/// The value of `ironbgpd_grpc_requests_too_large_total` for `method`, 0
/// while it has no series.
async fn too_large(daemon: &Daemon, method: &str) -> u64 {
    let text = metrics_text(daemon).await;
    let series = format!("ironbgpd_grpc_requests_too_large_total{{method=\"{method}\"}} ");
    text.lines()
        .find_map(|line| line.strip_prefix(&series))
        .map_or(0, |value| value.trim().parse().unwrap())
}

// ── The tests ───────────────────────────────────────────────────────────────

/// A batch for which a response listing every peer's next hop per route would
/// be over 4 MiB, with four established peers, gets either a response a
/// default client reads, with every route applied, or a refusal with nothing
/// applied. Which one happened is read back separately.
#[tokio::test]
async fn a_batch_is_answered_within_the_default_limit_or_refused_whole() {
    const PEERS: usize = 4;
    const ROUTES: u32 = 50_000;
    let peers = bind_peers(PEERS).await;
    let (_site, mut daemon) = daemon_with(&peers).await;
    let batch = batch_of(ROUTES);
    let request = batch.encode_to_vec();
    assert!(
        request.len() < DEFAULT_LIMIT / 2,
        "the request is well inside the limit"
    );

    let outcome = call(&daemon, ORIGINATE_ROUTES, request).await;
    let listed = originated(&mut daemon).await;

    // That the peers were sent the routes, so a per-peer listing would have
    // been large: each route has an entry for every peer.
    let per_peer_listing: usize = listed
        .iter()
        .map(|r| {
            // OriginatedRouteResult { prefix = 1; repeated AdvertisedNextHop = 2 }
            let hops: usize = r
                .advertised_next_hops
                .iter()
                .map(|a| {
                    let inner =
                        2 + a.peer_address.to_string().len() + 2 + a.next_hop.to_string().len();
                    2 + inner
                })
                .sum();
            2 + 2 + r.prefix.to_string().len() + hops
        })
        .sum();
    match outcome {
        Ok(response) => {
            assert!(response.len() <= DEFAULT_LIMIT);
            assert_eq!(Outcome::decode(&response[..]).unwrap().count, ROUTES);
            assert_eq!(
                listed.len(),
                ROUTES as usize,
                "an accepted batch is applied whole"
            );
            assert!(
                listed.iter().all(|r| r.advertised_next_hops.len() == PEERS),
                "every peer has every route"
            );
            assert!(
                per_peer_listing > DEFAULT_LIMIT,
                "a response listing every peer would be over the limit ({per_peer_listing} bytes)"
            );
        }
        Err(status) => {
            assert!(
                listed.is_empty(),
                "refused with {status:?}, but {} of {ROUTES} routes were applied",
                listed.len()
            );
        }
    }
}

/// The largest request the daemon takes (4 MiB) is applied and answered
/// within a default client's limit; one byte more is refused, applies nothing,
/// and is counted. The response is the same few bytes whatever the number of
/// peers.
async fn the_request_limit_holds(peers: usize) {
    let peers = bind_peers(peers).await;
    let (_site, mut daemon) = daemon_with(&peers).await;
    assert_eq!(too_large(&daemon, ORIGINATE_ROUTES).await, 0);

    let over = batch_of_size(DEFAULT_LIMIT + 1).encode_to_vec();
    let refused = call(&daemon, ORIGINATE_ROUTES, over)
        .await
        .expect_err("a request over the limit is refused");
    assert_eq!(refused.code(), tonic::Code::OutOfRange, "{refused:?}");
    assert!(
        originated(&mut daemon).await.is_empty(),
        "nothing was applied"
    );
    assert_eq!(too_large(&daemon, ORIGINATE_ROUTES).await, 1);

    let largest = batch_of_size(DEFAULT_LIMIT);
    let count = u32::try_from(largest.routes.len()).unwrap();
    let response = call(&daemon, ORIGINATE_ROUTES, largest.encode_to_vec())
        .await
        .expect("a request at the limit is applied, and its response read");
    assert_eq!(response, constant_response(count));
    assert_eq!(originated(&mut daemon).await.len(), count as usize);
    assert_eq!(too_large(&daemon, ORIGINATE_ROUTES).await, 1);
}

#[tokio::test]
async fn the_request_limit_holds_with_one_peer() {
    the_request_limit_holds(1).await;
}

#[tokio::test]
async fn the_request_limit_holds_with_four_peers() {
    the_request_limit_holds(4).await;
}

// ── A single change during a batch (#281) ───────────────────────────────────

const ORIGINATE_ROUTE: &str = "/ironbgp.v1.OriginationService/OriginateRoute";

/// The most entries of a batch one hold of the state lock applies
/// (`outbound_queue::HOLD_PREFIXES`, ADR-064). A hold also ends after 2 ms,
/// so a batch takes at least one hold per this many entries, and usually more.
const HOLD_ENTRIES: usize = 4_096;

/// The `i`th single change: a /32 outside the batches' range (10.0.0.0/8),
/// in 198.51.100.0/24 and up.
fn single(i: u32) -> Entry {
    Entry {
        prefix: format!("{}/32", Ipv4Addr::from(0xc633_6400 + i)),
        next_hop: "192.0.2.1".to_owned(),
        ..Entry::default()
    }
}

/// A count and the upper bound of the largest sample (the smallest bucket that
/// holds every sample) of one `kind` of a lock histogram on a `/metrics` page.
fn lock_histogram(text: &str, name: &str, kind: &str) -> (u64, f64) {
    let count = text
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}_count{{kind=\"{kind}\"}} ")))
        .map_or(0, |v| v.trim().parse().unwrap());
    let bucket = format!("{name}_bucket{{kind=\"{kind}\",le=\"");
    let largest = text
        .lines()
        .filter_map(|l| l.strip_prefix(&bucket))
        .filter_map(|rest| {
            let (le, n) = rest.split_once("\"} ")?;
            let n: u64 = n.trim().parse().ok()?;
            (n == count).then(|| le.parse::<f64>().unwrap_or(f64::INFINITY))
        })
        .fold(f64::INFINITY, f64::min);
    (count, largest)
}

/// What a run of [`single_changes_during`] saw.
#[derive(Debug)]
struct DuringBatch {
    routes: usize,
    /// The batch call, end to end.
    batch: Duration,
    /// Each single change made while the batch call was outstanding, end to
    /// end, in order.
    singles: Vec<Duration>,
    /// Holds of the state lock that applied the batch, and the bucket bound
    /// of the longest (wall-clock).
    batch_holds: (u64, f64),
    /// The single changes' waits for the lock: count and longest bucket.
    single_waits: (u64, f64),
    /// The single changes' own holds: count and longest bucket.
    single_holds: (u64, f64),
    /// With the store: the single changes' waits for its journal, count and
    /// longest bucket, and how many waited through more than one batch hold
    /// (`ironbgpd_single_change_waited_past_one_hold_total`).
    journal_waits: (u64, f64),
    past_one_hold: u64,
}

/// A client on its own connection.
async fn connect(port: u16) -> tonic::client::Grpc<tonic::transport::Channel> {
    let channel = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    tonic::client::Grpc::new(channel)
}

/// Sends `batch` with one established peer, and, on another connection, one
/// single change after another for as long as the batch call is outstanding.
/// Checks that the batch and every single change were applied.
async fn single_changes_during(batch: Batch, store: bool) -> DuringBatch {
    use std::sync::atomic::{AtomicBool, Ordering};

    let peers = bind_peers(1).await;
    let (_site, mut daemon) = daemon_with_store(&peers, store).await;
    let routes = batch.routes.len();
    let request = batch.encode_to_vec();
    assert!(request.len() <= DEFAULT_LIMIT);

    let done = std::sync::Arc::new(AtomicBool::new(false));
    let mut batch_client = connect(daemon.grpc_port).await;
    let mut single_client = connect(daemon.grpc_port).await;
    let batch_call = {
        let done = std::sync::Arc::clone(&done);
        tokio::spawn(async move {
            let start = Instant::now();
            batch_client.ready().await.unwrap();
            let response = batch_client
                .unary(
                    tonic::Request::new(request),
                    http::uri::PathAndQuery::from_static(ORIGINATE_ROUTES),
                    Raw,
                )
                .await;
            let took = start.elapsed();
            done.store(true, Ordering::SeqCst);
            (response, took)
        })
    };
    let mut singles = Vec::new();
    let mut i = 0;
    while !done.load(Ordering::SeqCst) {
        let start = Instant::now();
        single_client.ready().await.unwrap();
        single_client
            .unary(
                tonic::Request::new(single(i).encode_to_vec()),
                http::uri::PathAndQuery::from_static(ORIGINATE_ROUTE),
                Raw,
            )
            .await
            .expect("a single change is applied");
        singles.push(start.elapsed());
        i += 1;
    }
    let (response, batch) = batch_call.await.unwrap();
    let response = response.expect("the batch is applied");
    assert_eq!(
        Outcome::decode(&response.into_inner()[..]).unwrap().count,
        u32::try_from(routes).unwrap()
    );
    let listed = originated(&mut daemon).await;
    assert_eq!(
        listed.len(),
        routes + i as usize,
        "the batch and every single change are applied"
    );
    let text = metrics_text(&daemon).await;
    DuringBatch {
        routes,
        batch,
        singles,
        batch_holds: lock_histogram(
            &text,
            "ironbgpd_state_lock_hold_seconds",
            "grpc_originate_batch",
        ),
        single_waits: lock_histogram(&text, "ironbgpd_state_lock_wait_seconds", "grpc_originate"),
        single_holds: lock_histogram(&text, "ironbgpd_state_lock_hold_seconds", "grpc_originate"),
        journal_waits: lock_histogram(
            &text,
            "ironbgpd_originated_store_journal_wait_seconds",
            "grpc_originate",
        ),
        past_one_hold: text
            .lines()
            .find_map(|l| {
                l.strip_prefix(
                    "ironbgpd_single_change_waited_past_one_hold_total{kind=\"grpc_originate\"} ",
                )
            })
            .map_or(0, |v| v.trim().parse().unwrap()),
    }
}

/// #281: a batch of the largest size the daemon takes, and one a quarter of
/// that size, are applied in at least one hold per [`HOLD_ENTRIES`] entries,
/// with single changes made throughout, all of which are applied. That a
/// single change waits for at most one of those holds is shown in-process,
/// from the order of lock events (`grpc_batch_tests.rs`); here, against the
/// daemon binary, the count of holds is the check (no clock decides it), and
/// the single changes' latency is printed for the record. It is not
/// asserted. On a loaded 2-CPU runner a single change once took 580 ms end
/// to end while its lock wait stayed under 100 ms. It was queued on the
/// async worker that was judging the batch (since moved to the blocking
/// pool), and a worker that decodes a 4 MiB request can still stall one for
/// a few hundred milliseconds in a debug build (ADR-064, decision 9). That
/// is CPU scheduling, which a wall-clock bound here would measure, not the
/// lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_change_does_not_wait_for_a_batch_of_the_largest_size() {
    let mut runs = Vec::new();
    // Just under the limit (the largest batch the daemon applies), and a
    // quarter of it.
    for size in [DEFAULT_LIMIT - 64, DEFAULT_LIMIT / 4] {
        let run = single_changes_during(batch_of_size(size), false).await;
        let longest = run.singles.iter().max().copied().unwrap_or_default();
        eprintln!(
            "{} routes ({size} bytes): batch {:?} in {} holds (longest <= {} s); {} single \
             changes during it, longest {longest:?}; their lock waits <= {} s, their holds <= {} s",
            run.routes,
            run.batch,
            run.batch_holds.0,
            run.batch_holds.1,
            run.singles.len(),
            run.single_waits.1,
            run.single_holds.1,
        );
        runs.push(run);
    }
    for run in &runs {
        let at_least = run.routes.div_ceil(HOLD_ENTRIES) as u64;
        assert!(
            run.batch_holds.0 >= at_least,
            "{} routes were applied in {} holds of the state lock; a hold applies at most \
             {HOLD_ENTRIES}, so at least {at_least}",
            run.routes,
            run.batch_holds.0
        );
    }
}

/// #523: the same with `forwarding_state_after_crash` on, so that every
/// change is also written to the originated-route store under its journal.
/// The batch takes the journal one hold at a time, so no single change waits
/// through more than one batch hold: the daemon's own count of such waits
/// (`ironbgpd_single_change_waited_past_one_hold_total`, checked against the
/// lock trace in `grpc_batch_tests.rs`) stays at 0, and every single change's
/// journal wait is recorded. Before the fix every single change made during
/// the batch waited for all of it. Latency is printed, not asserted, for the
/// reason above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_store_a_single_change_does_not_wait_for_a_batch_of_the_largest_size() {
    for size in [DEFAULT_LIMIT - 64, DEFAULT_LIMIT / 4] {
        let run = single_changes_during(batch_of_size(size), true).await;
        let longest = run.singles.iter().max().copied().unwrap_or_default();
        eprintln!(
            "store on, {} routes ({size} bytes): batch {:?} in {} holds (longest <= {} s); {} \
             single changes during it, longest {longest:?}; their journal waits <= {} s, \
             lock waits <= {} s; waited past one hold: {}",
            run.routes,
            run.batch,
            run.batch_holds.0,
            run.batch_holds.1,
            run.singles.len(),
            run.journal_waits.1,
            run.single_waits.1,
            run.past_one_hold,
        );
        let at_least = run.routes.div_ceil(HOLD_ENTRIES) as u64;
        assert!(
            run.batch_holds.0 >= at_least,
            "{} routes in {} holds; at least {at_least}",
            run.routes,
            run.batch_holds.0
        );
        assert!(
            run.singles.len() > 1,
            "precondition: single changes were made during the batch"
        );
        assert_eq!(
            run.journal_waits.0,
            run.singles.len() as u64,
            "every single change's journal wait is recorded"
        );
        assert_eq!(
            run.past_one_hold, 0,
            "a single change waited for the store's journal through more than one batch hold"
        );
    }
}

// ── A refusal fits in its trailer ───────────────────────────────────────────

/// The longest status message the daemon sends (`grpc_batch::MESSAGE_BYTES`).
const MESSAGE_BYTES: usize = 1024;

/// A request of just under 4 MiB in which every entry is refused, as conflicts
/// (two entries for each prefix, with different MEDs) or as one prefix that
/// echoes back 4 MiB of text, is refused with its own status code and a
/// message of at most [`MESSAGE_BYTES`] that says how many problems there
/// were; nothing is applied. A message listing every problem would be far
/// larger than a client's header limit (hyper's 16 KiB), and the client would
/// get a transport error instead.
#[tokio::test]
async fn a_refusal_of_every_entry_of_the_largest_batch_reaches_the_client() {
    let peers = bind_peers(1).await;
    let (_site, mut daemon) = daemon_with(&peers).await;

    // Pairs for one prefix, differing in their MED.
    let field = |e: &Entry| prost::encoding::message::encoded_len(1, e);
    let mut routes = Vec::new();
    let mut size = 0;
    for i in 0_u32.. {
        let next = Entry {
            med: Some(i % 2),
            ..entry(i / 2)
        };
        if size + field(&next) > DEFAULT_LIMIT - 64 {
            break;
        }
        size += field(&next);
        routes.push(next);
    }
    // An even number, so that every entry has its pair.
    routes.truncate(routes.len() / 2 * 2);
    let pairs = routes.len() / 2;
    let conflicts = Batch { routes };

    // One entry whose prefix is not a prefix, and is about 4 MiB long.
    let echoed = Batch {
        routes: vec![Entry {
            prefix: "x".repeat(DEFAULT_LIMIT - 64),
            ..entry(0)
        }],
    };

    for (name, batch, count) in [
        ("conflicts", conflicts, Some(pairs)),
        ("echo", echoed, None),
    ] {
        let status = call(&daemon, ORIGINATE_ROUTES, batch.encode_to_vec())
            .await
            .expect_err("every entry is refused");
        assert_eq!(
            status.code(),
            tonic::Code::InvalidArgument,
            "{name}: {status:?}"
        );
        assert!(
            status.message().len() <= MESSAGE_BYTES,
            "{name}: a message of {} bytes",
            status.message().len()
        );
        if let Some(count) = count {
            assert!(
                status.message().starts_with(&format!("{count} problem(s)")),
                "{name}: {}",
                status.message()
            );
        }
        assert!(
            originated(&mut daemon).await.is_empty(),
            "{name}: nothing applied"
        );
    }
}
