//! SPIKE microbenchmark, not for merge: how Loc-RIB insert + best-path
//! selection scales when the table is sharded by prefix across threads.
//!
//! Builds a synthetic multi-peer full-table load (default 8 peers x ~1.1M
//! IPv4 prefixes; each peer's route has its own neighboring AS, `AS_PATH` length,
//! MED and next hop), interleaved the way concurrent peers arrive. The routes
//! are built and partitioned by prefix hash before the clock starts. The clock
//! covers only `LocRib::insert` (candidate upsert, next-hop watch, best-path
//! selection, best table), one `LocRib` per shard, one thread per shard.
//!
//! The oracle is `AlwaysReachable`, so the daemon's kernel next-hop lookups
//! (about a fifth of its loop in the 8-peer profile) are not included.
//!
//! ```text
//! cargo run --release -p pathvector-rib --example shard_scaling -- [peers] [prefixes] [shards,...]
//! ```

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{
    hash::BuildHasher,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use pathvector_rib::{LocRib, PeerId, Route, RouteBuilder, oracle::AlwaysReachable};
use pathvector_types::{AsPath, Asn, Med, NextHop, Nlri, Origin, PeerType};

/// A fixed, cheap mixer so the data set is the same on every run.
fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

fn nlri(i: u32) -> Nlri<Ipv4Addr> {
    // 1.0.0.0/24 upwards: distinct /24s.
    let base = 0x0100_0000u32 + (i << 8);
    Nlri::new(Ipv4Addr::from(base), 24).expect("valid /24")
}

fn route(peer: u32, i: u32) -> Route<Ipv4Addr> {
    let h = mix(u64::from(peer) << 32 | u64::from(i));
    let len = 2 + (h % 6) as usize;
    let mut asns = vec![Asn::new(64512 + peer)];
    asns.extend((1..len).map(|k| {
        #[allow(clippy::cast_possible_truncation)]
        let a = 1000 + (mix(h + k as u64) % 60_000) as u32;
        Asn::new(a)
    }));
    let mut b = RouteBuilder::new(nlri(i), Origin::Igp, AsPath::from_sequence(asns))
        .peer_type(PeerType::External)
        .peer_bgp_id(Ipv4Addr::new(
            10,
            255,
            0,
            u8::try_from(peer).expect("<256 peers"),
        ))
        .next_hop(NextHop::V4(Ipv4Addr::new(
            192,
            0,
            2,
            u8::try_from(peer).expect("<256 peers"),
        )));
    if h & 0x100 != 0 {
        #[allow(clippy::cast_possible_truncation)]
        let med = ((h >> 12) % 1000) as u32;
        b = b.med(Med::new(med));
    }
    b.build()
}

fn shard_of(n: Nlri<Ipv4Addr>, shards: usize) -> usize {
    let h = std::hash::BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
        .hash_one(n);
    #[allow(clippy::cast_possible_truncation)]
    let h = h as usize;
    h % shards
}

type Item = (PeerId, Arc<Route<Ipv4Addr>>);

/// Arrival order: peers interleaved in chunks of `CHUNK` prefixes, as
/// concurrent sessions' UPDATEs reach the loop.
fn build(peers: u32, prefixes: u32) -> Vec<Item> {
    const CHUNK: u32 = 500;
    let mut out = Vec::with_capacity((peers * prefixes) as usize);
    let mut start = 0;
    while start < prefixes {
        let end = (start + CHUNK).min(prefixes);
        for p in 1..=peers {
            let id = PeerId::new(IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                0,
                u8::try_from(p).expect("<256 peers"),
            )));
            for i in start..end {
                // Each peer lacks ~2% of the table, as real collector peers do.
                if mix(u64::from(p) * 7_919 + u64::from(i)).is_multiple_of(50) {
                    continue;
                }
                out.push((id, Arc::new(route(p, i))));
            }
        }
        start = end;
    }
    out
}

fn run(items: &[Item], shards: usize) -> (Duration, usize) {
    // Partition outside the clock, preserving order within each shard (so
    // per-(peer, prefix) order is kept).
    let mut parts: Vec<Vec<Item>> = (0..shards).map(|_| Vec::new()).collect();
    for (p, r) in items {
        parts[shard_of(r.nlri, shards)].push((*p, Arc::clone(r)));
    }
    let mut ribs: Vec<LocRib<Ipv4Addr>> = (0..shards).map(|_| LocRib::new()).collect();
    let start = Instant::now();
    std::thread::scope(|s| {
        for (rib, part) in ribs.iter_mut().zip(parts) {
            s.spawn(move || {
                for (peer, route) in part {
                    std::hint::black_box(rib.insert(peer, route, &AlwaysReachable));
                }
            });
        }
    });
    let took = start.elapsed();
    let len = ribs.iter().map(LocRib::len).sum();
    drop(ribs);
    (took, len)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let peers: u32 = args.get(1).map_or(8, |s| s.parse().expect("peers"));
    let prefixes: u32 = args
        .get(2)
        .map_or(1_100_000, |s| s.parse().expect("prefixes"));
    let shard_list: Vec<usize> = args.get(3).map_or_else(
        || vec![1, 2, 4, 8, 16],
        |s| s.split(',').map(|x| x.parse().expect("shards")).collect(),
    );
    eprintln!("building {peers} peers x {prefixes} prefixes ...");
    let items = build(peers, prefixes);
    eprintln!("{} routes", items.len());
    println!("| Shards (threads) | Insert wall, median of 3 | Speedup vs 1 | Routes/s |");
    println!("|---|---|---|---|");
    let mut base = None;
    for &n in &shard_list {
        let mut times: Vec<Duration> = (0..3).map(|_| run(&items, n).0).collect();
        times.sort();
        let t = times[1];
        let b = *base.get_or_insert(t);
        #[allow(clippy::cast_precision_loss)]
        let rate = items.len() as f64 / t.as_secs_f64();
        println!(
            "| {n} | {:.2} s ({:.2}–{:.2}) | {:.2}x | {:.1} M |",
            t.as_secs_f64(),
            times[0].as_secs_f64(),
            times[2].as_secs_f64(),
            b.as_secs_f64() / t.as_secs_f64(),
            rate / 1e6
        );
    }
}
