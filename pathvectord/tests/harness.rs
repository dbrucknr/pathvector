//! Tests of the test harness in `common`, where a fault would show up as a
//! flaky daemon test rather than as a failure of its own.

mod common;

use std::{
    io::ErrorKind,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use common::*;

/// #327: while [`RoutePeer::take_over`] completes the handshake, nothing else
/// can take the peer's port, and the peer still listens on it for the daemon's
/// next start.
///
/// The intruder binds the port in the window in which the old harness had
/// closed it. There it succeeded, and the harness then panicked binding the
/// port again ("Address already in use"); here the bind must fail.
#[tokio::test]
async fn a_route_peer_keeps_its_port_through_a_take_over() {
    let peer = RoutePeer::bind().await;
    let site = peer.site("");
    let daemon = site.start().await;

    let mut intruder = None;
    let dialled = peer.dialled().await;
    let mut session = peer
        .take_over_with(dialled, &daemon, || {
            intruder = Some(std::net::TcpListener::bind((ROUTE_PEER, peer.port())));
        })
        .await;
    let taken = intruder.expect("called in the window");
    assert_eq!(
        taken.as_ref().map_err(std::io::Error::kind).err(),
        Some(ErrorKind::AddrInUse),
        "another socket took the peer's port during the handshake: {taken:?}"
    );
    session.initial_update().await;
    daemon.kill();

    // The daemon's next start dials the same port, and the session comes up.
    let daemon = site.start().await;
    let mut session = peer.accept(&daemon).await;
    session.initial_update().await;
}

/// Ports chosen together are distinct, and none is in use on IPv6 alone.
#[test]
fn free_ports_are_distinct_and_free_on_both_families() {
    // Ports held on IPv6 alone that the kernel may hand out on IPv4.
    let held: Vec<_> = (0..32)
        .filter_map(|_| {
            let v6 =
                socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).ok()?;
            v6.set_only_v6(true).ok()?;
            v6.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())
                .ok()?;
            v6.listen(1).ok()?;
            let port = v6.local_addr().ok()?.as_socket()?.port();
            Some((v6, port))
        })
        .collect();

    for _ in 0..50 {
        let ports: [u16; 4] = free_ports();
        let distinct: std::collections::BTreeSet<_> = ports.iter().collect();
        assert_eq!(distinct.len(), ports.len(), "{ports:?}");
        for port in ports {
            assert!(
                held.iter().all(|&(_, p)| p != port),
                "{port} is held on IPv6"
            );
        }
    }
}

/// #253: a [`ClosedPort`] refuses connections, and while it is held nothing
/// can take the port and answer them, as a released [`free_port`] could.
///
/// The intruders bind as a daemon's or a peer's listener does, with
/// `SO_REUSEADDR` (tokio sets it on Unix).
#[tokio::test]
async fn a_closed_port_stays_closed() {
    let closed = ClosedPort::bind();
    let port = closed.port();

    for intruder in [
        tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await,
        tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await,
    ] {
        assert_eq!(
            intruder.as_ref().map_err(std::io::Error::kind).err(),
            Some(ErrorKind::AddrInUse),
            "another socket took the closed port: {intruder:?}"
        );
    }
    let dialled = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await;
    assert_eq!(
        dialled.as_ref().map_err(std::io::Error::kind).err(),
        Some(ErrorKind::ConnectionRefused),
        "{dialled:?}"
    );
}
