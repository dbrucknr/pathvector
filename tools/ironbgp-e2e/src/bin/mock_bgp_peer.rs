//! A minimal, deterministic BGP speaker for the `ironbgp-e2e` RFC 9234
//! route-leak-prevention test.
//!
//! Listens on `:179`, accepts ironbgpd's dial-in connection, completes the
//! OPEN/KEEPALIVE handshake, then sends two UPDATEs:
//!
//! - `203.0.113.0/24` (TEST-NET-3) carrying a deliberately pre-attached
//!   `ONLY_TO_CUSTOMER` attribute — simulating a route that already leaked
//!   somewhere upstream. ironbgpd, configured with `role = "provider"` for
//!   this peer (i.e. this peer is ironbgpd's Customer), must reject it: a
//!   well-behaved Customer never sends OTC at all (RFC 9234 §5).
//! - `198.51.100.0/24` (TEST-NET-2), a clean announcement with no OTC — must
//!   be accepted.
//!
//! Deliberately does **not** advertise a Role capability of its own —
//! simulates a legacy/non-RFC-9234-aware customer router, which is exactly
//! the scenario the RFC's own non-strict default exists for: Role absence on
//! one side must not disable enforcement on the other.
//!
//! Unlike `mock_rtr_server.rs`, this reuses `ironbgp-session`'s own
//! `BgpMessage` encoder rather than hand-rolling the wire format. That
//! independence mattered there because the RTR *decoder* was the code under
//! test. Here, the thing under test is ironbgpd's daemon and policy
//! layer, not `ironbgp-session`'s codec (already covered by its own unit
//! tests, proptests, and fuzz targets) — so reusing the crate is the right
//! call, not circular.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ironbgp_session::framing::BgpCodec;
use ironbgp_session::message::{BgpMessage, Capability, OpenMessage, PathAttribute, UpdateMessage};
use ironbgp_types::{AfiSafi, AsPath, Asn, Origin};
use tokio::net::TcpListener;
use tokio_util::codec::Framed;

const MOCK_AS: u16 = 65099;
const MOCK_BGP_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 99);
const LEAKED_PREFIX: &str = "203.0.113.0/24";
const CLEAN_PREFIX: &str = "198.51.100.0/24";
/// Arbitrary upstream ASN the "leaked" route's OTC attribute names — distinct
/// from both `MOCK_AS` and ironbgpd's own configured local AS.
const UPSTREAM_AS: u32 = 65100;

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_peer listening on :179");
    loop {
        let (stream, addr) = listener.accept().await.expect("accept connection");
        println!("accepted connection from {addr}");
        tokio::spawn(handle_connection(stream));
    }
}

async fn handle_connection(stream: tokio::net::TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: MOCK_AS,
        hold_time: 9,
        bgp_id: MOCK_BGP_ID,
        capabilities: vec![
            Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
            Capability::FourByteAsn(u32::from(MOCK_AS)),
        ],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }

    let leaked = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(MOCK_AS))])),
            PathAttribute::NextHop(MOCK_BGP_ID),
            PathAttribute::OnlyToCustomer(Asn::new(UPSTREAM_AS)),
        ],
        announced: vec![LEAKED_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(leaked)).await.is_err() {
        return;
    }
    println!("sent leaked route {LEAKED_PREFIX} (OTC = AS{UPSTREAM_AS})");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(MOCK_AS))])),
            PathAttribute::NextHop(MOCK_BGP_ID),
        ],
        announced: vec![CLEAN_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean route {CLEAN_PREFIX}");

    // Keep the session alive (short hold_time in the e2e config) while the
    // test polls ironbgpd's gRPC surface for the outcome.
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
            }
            msg = framed.next() => {
                if !matches!(msg, Some(Ok(_))) {
                    return;
                }
            }
        }
    }
}

/// A KEEPALIVE timer whose first tick is one `period` from now. Unlike a
/// `sleep` created inside a `select!` loop, it is not restarted by each
/// message received.
fn keepalive_every(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::keepalive_every;

    /// ironbgpd, with the 9 s hold time this mock advertises, sends a
    /// KEEPALIVE every 3 s (RFC 4271 §4.4). Counts the KEEPALIVEs the mock's
    /// loop sends in 30 s while such messages arrive every `gap`.
    async fn keepalives_sent(gap: Duration, old_sleep: bool) -> u32 {
        let (tx, mut rx) = mpsc::channel::<()>(1);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(gap).await;
                if tx.send(()).await.is_err() {
                    return;
                }
            }
        });
        let end = tokio::time::sleep(Duration::from_secs(30));
        tokio::pin!(end);
        let mut keepalive = keepalive_every(Duration::from_secs(3));
        let mut sent = 0;
        loop {
            if old_sleep {
                tokio::select! {
                    () = &mut end => return sent,
                    () = tokio::time::sleep(Duration::from_secs(3)) => sent += 1,
                    _ = rx.recv() => {}
                }
            } else {
                tokio::select! {
                    () = &mut end => return sent,
                    _ = keepalive.tick() => sent += 1,
                    _ = rx.recv() => {}
                }
            }
        }
    }

    /// The peer must send at least once per hold time (9 s) however often
    /// ironbgpd's messages arrive; the interval sends every 3 s.
    #[tokio::test(start_paused = true)]
    async fn the_interval_sends_every_three_seconds_whatever_arrives() {
        for gap in [
            Duration::from_millis(500),
            Duration::from_millis(2_900),
            Duration::from_secs(3),
        ] {
            let sent = keepalives_sent(gap, false).await;
            assert!(
                sent >= 9,
                "{sent} KEEPALIVEs in 30 s with messages every {gap:?}"
            );
        }
    }

    /// Control: the `sleep` re-created in each pass of the loop, as the mocks
    /// had it, never fires while messages arrive less than 3 s apart, so
    /// ironbgpd's hold timer would expire the session.
    #[tokio::test(start_paused = true)]
    async fn a_sleep_rearmed_per_message_sends_nothing() {
        assert_eq!(keepalives_sent(Duration::from_millis(2_900), true).await, 0);
    }
}
