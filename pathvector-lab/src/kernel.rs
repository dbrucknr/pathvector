//! Linux kernel routes: `ip -j route show exact` and the timestamped
//! `ip -ts monitor route` log kept by the `fibmon` sidecar.
//!
//! Shared by every receiver whose forwarding is the Linux kernel of its
//! container (FRR, BIRD, and cEOS, which programs the kernel too).

use std::net::IpAddr;

use serde::Serialize;
use serde_json::Value;

use crate::router::{KernelRoute, Prefix};

/// Parses `ip -j route show exact <prefix>` (either family).
///
/// # Errors
///
/// When the output is not a JSON array of route objects.
pub fn parse_ip_route_json(raw: &str) -> Result<Vec<KernelRoute>, String> {
    let trimmed = raw.trim();
    // An empty answer is `[]`; no output at all is not an answer.
    let v: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("ip -j route: not JSON: {e}"))?;
    let arr = v.as_array().ok_or("ip -j route: not an array")?;
    arr.iter()
        .map(|r| {
            let obj = r.as_object().ok_or("ip -j route: entry is not an object")?;
            if !obj.contains_key("dst") {
                return Err("ip -j route: entry has no dst".to_owned());
            }
            let s = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_owned);
            Ok(KernelRoute {
                // iproute2 omits "type" for unicast routes.
                route_type: s("type").unwrap_or_else(|| "unicast".to_owned()),
                protocol: s("protocol"),
                gateway: s("gateway"),
                dev: s("dev"),
            })
        })
        .collect()
}

/// One line of `ip -ts monitor route`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RouteEvent {
    /// Seconds since the Unix epoch.
    pub t: f64,
    pub deleted: bool,
    pub route_type: String,
    /// The destination as printed: a host route has no length.
    pub dst: String,
    pub line: String,
}

impl RouteEvent {
    /// Whether this event is about exactly `prefix` in the main table.
    #[must_use]
    pub fn is_for(&self, prefix: Prefix) -> bool {
        if self.line.contains(" table ") {
            return false;
        }
        let host = (prefix.addr.is_ipv4() && prefix.len == 32)
            || (prefix.addr.is_ipv6() && prefix.len == 128);
        let (addr, len) = match self.dst.split_once('/') {
            Some((a, l)) => (a, l.parse::<u8>().ok()),
            None => (self.dst.as_str(), host.then_some(prefix.len)),
        };
        addr.parse::<IpAddr>().ok() == Some(prefix.addr) && len == Some(prefix.len)
    }
}

const ROUTE_TYPES: &[&str] = &[
    "unicast",
    "local",
    "broadcast",
    "multicast",
    "throw",
    "unreachable",
    "prohibit",
    "blackhole",
    "nat",
    "anycast",
];

/// Parses the `ip -ts monitor route` log. Every non-empty line must parse:
/// a log that cannot be read is an error, not an empty history.
///
/// The timestamps are the container's local time, which the topology pins
/// to UTC.
///
/// # Errors
///
/// On the first line that cannot be parsed.
pub fn parse_monitor_log(raw: &str) -> Result<Vec<RouteEvent>, String> {
    let mut events = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let rest = line
            .strip_prefix('[')
            .ok_or_else(|| format!("route monitor: no timestamp: {line:?}"))?;
        let (ts, rest) = rest
            .split_once("] ")
            .ok_or_else(|| format!("route monitor: no timestamp: {line:?}"))?;
        let t = parse_utc_timestamp(ts)
            .ok_or_else(|| format!("route monitor: bad timestamp: {line:?}"))?;
        let (deleted, rest) = match rest.strip_prefix("Deleted ") {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let mut words = rest.split_whitespace();
        let first = words
            .next()
            .ok_or_else(|| format!("route monitor: empty route: {line:?}"))?;
        let (route_type, dst) = if ROUTE_TYPES.contains(&first) {
            let dst = words
                .next()
                .ok_or_else(|| format!("route monitor: no destination: {line:?}"))?;
            (first.to_owned(), dst.to_owned())
        } else {
            ("unicast".to_owned(), first.to_owned())
        };
        events.push(RouteEvent {
            t,
            deleted,
            route_type,
            dst,
            line: line.to_owned(),
        });
    }
    Ok(events)
}

/// `YYYY-MM-DDTHH:MM:SS.ffffff` in UTC to seconds since the epoch.
#[must_use]
pub fn parse_utc_timestamp(ts: &str) -> Option<f64> {
    let (date, time) = ts.split_once('T')?;
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let hh: i64 = t.next()?.parse().ok()?;
    let mm: i64 = t.next()?.parse().ok()?;
    let ss: f64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hh > 23 || mm > 59 || !(0.0..61.0).contains(&ss) {
        return None;
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    #[allow(clippy::cast_precision_loss)]
    let secs = (days * 86_400 + hh * 3600 + mm * 60) as f64;
    Some(secs + ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured from FRR 10.7.1 in the frr-block lab.
    const MONITOR: &str = "\
[2026-12-05T13:54:23.615218] blackhole 192.0.2.1 proto 196 metric 20
[2026-12-05T13:54:24.334261] local fe80::7098:8bff:fe3c:8769 dev eth0 table local proto kernel metric 0 pref medium
[2026-12-05T13:54:53.239055] blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T13:54:53.239091] blackhole 2001:db8:200::10 dev lo proto bgp metric 20 pref medium
[2026-12-05T13:55:01.000001] Deleted blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T13:55:02.5] 203.0.113.10 via 203.0.113.10 dev eth3 proto bgp metric 20
";

    fn host(s: &str) -> Prefix {
        Prefix::host(s.parse().unwrap())
    }

    #[test]
    fn timestamps_are_utc_epoch_seconds() {
        // date -u -d 2026-12-05T13:54:53 +%s
        let t = parse_utc_timestamp("2026-12-05T13:54:53.239055").unwrap();
        assert!((t - 1_796_478_893.239_055).abs() < 1e-6, "{t}");
        assert_eq!(parse_utc_timestamp("1970-01-01T00:00:00.0"), Some(0.0));
        assert_eq!(parse_utc_timestamp("2026-13-01T00:00:00"), None);
        assert_eq!(parse_utc_timestamp("garbage"), None);
    }

    #[test]
    fn monitor_lines_parse_with_type_and_deletion() {
        let ev = parse_monitor_log(MONITOR).unwrap();
        assert_eq!(ev.len(), 6);
        assert_eq!(ev[2].route_type, "blackhole");
        assert!(ev[2].is_for(host("203.0.113.10")));
        assert!(!ev[2].is_for(host("203.0.113.1")));
        assert!(ev[3].is_for(host("2001:db8:200::10")));
        assert!(ev[4].deleted);
        assert_eq!(ev[5].route_type, "unicast");
        // A local-table route is not a forwarding entry for the prefix.
        assert!(!ev[1].is_for(host("fe80::7098:8bff:fe3c:8769")));
    }

    #[test]
    fn an_unreadable_monitor_line_is_an_error() {
        assert!(parse_monitor_log("blackhole 203.0.113.10 proto bgp\n").is_err());
        assert!(parse_monitor_log("[not-a-time] blackhole 203.0.113.10\n").is_err());
    }

    #[test]
    fn captured_kernel_answers_parse() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/frr-10.7.1");
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).unwrap();
        assert!(parse_ip_route_json(&read("kernel-v4-blackhole.json")).unwrap()[0].is_discard());
        assert!(parse_ip_route_json(&read("kernel-v6-blackhole.json")).unwrap()[0].is_discard());
        assert!(
            parse_ip_route_json(&read("kernel-v6-absent.json"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn ip_route_json_reads_type_and_defaults_to_unicast() {
        let r = parse_ip_route_json(
            r#"[{"type":"blackhole","dst":"203.0.113.10","protocol":"bgp","metric":20,"flags":[]}]"#,
        )
        .unwrap();
        assert!(r[0].is_discard());
        let r = parse_ip_route_json(
            r#"[{"dst":"203.0.113.10","gateway":"203.0.113.10","dev":"eth3","protocol":"bgp","flags":[]}]"#,
        )
        .unwrap();
        assert_eq!(r[0].route_type, "unicast");
        assert!(!r[0].is_discard());
        assert!(parse_ip_route_json("[]").unwrap().is_empty());
        assert!(parse_ip_route_json("").is_err());
        assert!(parse_ip_route_json("Error: any valid prefix is expected").is_err());
        assert!(parse_ip_route_json(r#"[{"type":"blackhole"}]"#).is_err());
    }
}
