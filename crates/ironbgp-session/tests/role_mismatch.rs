//! RFC 9234 §4.2 Role Mismatch over real loopback TCP: the peer's OPEN bytes
//! in, the session's NOTIFICATION bytes, counter and log line out.
//!
//! RFC 9234 §4.1 gives the BGP Role Capability as code 9, length 1, value 0-4
//! assigned and 5-255 unassigned. §4.2: "If the BGP Role Capability is
//! advertised, and one is also received from the peer, the Roles MUST
//! correspond to the relationships in Table 2. If the Roles do not correspond,
//! the BGP speaker MUST reject the connection using the Role Mismatch
//! Notification (code 2, subcode 11)."
//!
//! The metrics recorder is thread-local, so each test runs on a
//! current-thread runtime. The log subscriber is process-wide ([`log`]), and
//! every test installs it before anything else.
//!
//! Why not a thread-local subscriber (`set_default`): `tracing` caches per
//! process whether anything wants a span or event, decided when the callsite
//! is first reached. While only one subscriber is registered, tracing-core
//! decides from the default subscriber *of the thread that reaches it first*
//! (`Rebuilder::JustOne`). The control test reaches the `session` span with
//! no subscriber of its own, so if it got there first, after this test had
//! set its own, the span was cached as unwanted: the WARN line was still
//! logged, but without the `session{peer=...}` span, in a few runs per
//! thousand under `cargo test`'s threads. A global subscriber is every
//! thread's default, so whichever thread is first decides for it. The test
//! below makes another thread reach the span first on purpose.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use ironbgp_session::fsm::SendHoldTime;
use ironbgp_session::message::Capability;
use ironbgp_session::transport::{
    IdleHoldPolicy, SessionConfig, SessionHandle, SpawnedSessionHandle, spawn,
};
use ironbgp_types::Role;

const TIMEOUT: Duration = Duration::from_secs(5);
const OPEN: u8 = 1;
const NOTIFICATION: u8 = 3;
const KEEPALIVE: u8 = 4;
const COUNTER: &str = "ironbgp_session_open_refused_total";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything logged in this process, by every test: the subscriber is
/// installed as the global default on first use. Call it before a test does
/// anything that can log or open a span, so that no thread reaches a callsite
/// while the subscriber is only half installed.
fn log() -> &'static Captured {
    static LOG: OnceLock<Captured> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("nothing else in this binary sets a global subscriber");
        log
    })
}

/// The configuration of a session that advertises the Customer Role and
/// dials `peer`.
fn customer(peer: SocketAddr) -> SessionConfig {
    SessionConfig {
        ttl: ironbgp_session::transport::ttl::SessionTtl::OsDefault,
        close_drains: ironbgp_session::transport::CloseDrains::default(),
        local_as: 64496,
        local_bgp_id: Ipv4Addr::new(192, 0, 2, 1),
        hold_time: 90,
        capabilities: vec![
            Capability::FourByteAsn(64496),
            Capability::Role(Role::Customer),
        ],
        required_capabilities: vec![],
        peer_as: Some(64497),
        confederation_member: false,
        public_as: 64496,
        peer_addr: peer,
        tcp_md5: None,
        idle_hold: IdleHoldPolicy::default(),
        connect_retry_time: Duration::from_millis(100),
        send_hold_time: SendHoldTime::default(),
    }
}

/// A session that advertises the Customer Role and dials `listener`.
async fn start_as_customer(listener: &TcpListener) -> SpawnedSessionHandle {
    let handle = spawn(customer(listener.local_addr().unwrap()));
    handle.start().await;
    handle
}

async fn read_message(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    tokio::time::timeout(TIMEOUT, async {
        let mut header = [0u8; 19];
        stream.read_exact(&mut header).await.ok()?;
        let length = usize::from(u16::from_be_bytes([header[16], header[17]]));
        let mut body = vec![0; length - header.len()];
        stream.read_exact(&mut body).await.ok()?;
        Some((header[18], body))
    })
    .await
    .expect("timed out waiting for the session")
}

/// Accepts the session's dial, reads its OPEN and answers with an OPEN from AS
/// 64497 carrying one Role Capability per value in `roles`, as raw TLVs.
async fn answer_with_roles(listener: &TcpListener, roles: &[u8]) -> TcpStream {
    let (mut stream, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .expect("the session never dialled")
        .unwrap();
    assert_eq!(read_message(&mut stream).await.unwrap().0, OPEN);

    let mut caps = vec![65, 4, 0, 0, 0xfb, 0xf1]; // four-octet AS 64497
    for &role in roles {
        caps.extend([9, 1, role]);
    }
    // Version 4, AS 64497, hold time 90, BGP Identifier 192.0.2.2.
    let mut body = vec![4, 0xfb, 0xf1, 0, 90, 192, 0, 2, 2];
    let length = u8::try_from(caps.len()).unwrap();
    body.extend([length + 2, 2, length]);
    body.extend_from_slice(&caps);
    let mut message = vec![0xff; 16];
    message.extend(u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    message.push(OPEN);
    message.extend(body);
    stream.write_all(&message).await.unwrap();
    stream
}

/// `ironbgp_session_open_refused_total{reason="role_mismatch"}` for the
/// loopback peer, if the series exists.
fn mismatches(snapshotter: &Snapshotter) -> Option<u64> {
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .find_map(|(key, _, _, value)| {
            let key = key.key();
            let label = |name: &str| {
                key.labels()
                    .find(|l| l.key() == name)
                    .map(|l| l.value().to_owned())
            };
            match value {
                DebugValue::Counter(n)
                    if key.name() == COUNTER
                        && label("peer").as_deref() == Some("127.0.0.1")
                        && label("reason").as_deref() == Some("role_mismatch") =>
                {
                    Some(n)
                }
                _ => None,
            }
        })
}

/// An unassigned Role (5) from a peer of a Customer: refused with 2/11 on the
/// wire, counted once for that peer, and logged with the reason and values.
#[tokio::test(flavor = "current_thread")]
async fn an_unassigned_role_is_refused_counted_and_logged() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let log = log();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // The `session` span's callsite is first reached by a thread with no
    // subscriber of its own, as the control test's thread may do. That must
    // not stop this test's lines from being logged in the span.
    let peer_addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        drop(ironbgp_session::transport::session_span(&customer(
            peer_addr,
        )));
    })
    .join()
    .unwrap();
    let _handle = start_as_customer(&listener).await;
    let mut peer = answer_with_roles(&listener, &[5]).await;

    assert_eq!(
        read_message(&mut peer).await,
        Some((NOTIFICATION, vec![2, 11]))
    );
    assert_eq!(read_message(&mut peer).await, None, "the session closed");
    assert_eq!(mismatches(&snapshotter), Some(1));

    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("BGP Role Mismatch"))
        .unwrap_or_else(|| panic!("no Role Mismatch line in:\n{text}"));
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("reason=\"unassigned\""), "{line}");
    assert!(line.contains("local_role=3"), "{line}");
    assert!(line.contains("received_roles=[5]"), "{line}");
    assert!(line.contains("peer=127.0.0.1"), "{line}");
}

/// Control: a Provider answering a Customer is in Table 2, so the session
/// proceeds and nothing is counted.
#[tokio::test(flavor = "current_thread")]
async fn a_corresponding_role_proceeds_and_is_not_counted() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    log();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _handle = start_as_customer(&listener).await;
    let mut peer = answer_with_roles(&listener, &[0]).await;

    assert_eq!(read_message(&mut peer).await, Some((KEEPALIVE, vec![])));
    assert_eq!(mismatches(&snapshotter).unwrap_or(0), 0);
}
