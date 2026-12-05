//! The FRR receiver adapter: `vtysh` JSON for the BGP table and sessions,
//! and the container's kernel for the FIB.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use crate::exec::{docker_exec, now};
use crate::kernel::parse_ip_route_json;
use crate::router::{BgpRoute, Family, KernelRoute, Observed, Prefix, Receiver, SessionIdentity};

const TIMEOUT: Duration = Duration::from_secs(10);

/// An FRR router in a running lab, addressed by its container name.
pub struct Frr {
    pub container: String,
}

impl Frr {
    async fn vtysh(&self, command: &str) -> Result<(String, f64), String> {
        let o = docker_exec(&self.container, &["vtysh", "-c", command], TIMEOUT).await?;
        Ok((o.stdout, now()))
    }
}

impl Receiver for Frr {
    async fn version(&self) -> Result<Observed<String>, String> {
        let (raw, at) = self.vtysh("show version").await?;
        let value = parse_version(&raw)?;
        Ok(Observed { value, raw, at })
    }

    async fn session(&self, peer: IpAddr) -> Result<Observed<BTreeMap<Family, String>>, String> {
        let (raw, at) = self.vtysh("show bgp summary json").await?;
        let value = parse_summary(&raw, peer)?;
        Ok(Observed { value, raw, at })
    }

    fn is_established(state: &str) -> bool {
        state == "Established"
    }

    async fn session_identity(&self, peer: IpAddr) -> Result<Observed<SessionIdentity>, String> {
        let (raw, at) = self
            .vtysh(&format!("show bgp neighbors {peer} json"))
            .await?;
        let value = parse_neighbor(&raw, peer)?;
        Ok(Observed { value, raw, at })
    }

    async fn bgp_route(&self, prefix: Prefix) -> Result<Observed<Option<BgpRoute>>, String> {
        let afi = match prefix.family() {
            Family::Ipv4 => "ipv4",
            Family::Ipv6 => "ipv6",
        };
        let (raw, at) = self
            .vtysh(&format!("show bgp {afi} unicast {prefix} json"))
            .await?;
        let value = parse_bgp_prefix(&raw, prefix)?;
        Ok(Observed { value, raw, at })
    }

    async fn kernel_routes(&self, prefix: Prefix) -> Result<Observed<Vec<KernelRoute>>, String> {
        let fam = match prefix.family() {
            Family::Ipv4 => "-4",
            Family::Ipv6 => "-6",
        };
        let p = prefix.to_string();
        let o = docker_exec(
            &self.container,
            &["ip", "-j", fam, "route", "show", "exact", &p],
            TIMEOUT,
        )
        .await?;
        let at = now();
        let value = parse_ip_route_json(&o.stdout)?;
        Ok(Observed {
            value,
            raw: o.stdout,
            at,
        })
    }

    async fn diagnostics(&self) -> Vec<(String, Result<String, String>)> {
        let mut out = Vec::new();
        for (file, cmd) in [
            ("running-config.txt", "show running-config"),
            ("bgp-summary.json", "show bgp summary json"),
            ("bgp-neighbors.json", "show bgp neighbors json"),
            ("bgp-ipv4.json", "show bgp ipv4 unicast json"),
            ("bgp-ipv6.json", "show bgp ipv6 unicast json"),
            ("route-ipv4.json", "show ip route json"),
            ("route-ipv6.json", "show ipv6 route json"),
            ("version.txt", "show version"),
        ] {
            out.push((file.to_owned(), self.vtysh(cmd).await.map(|(s, _)| s)));
        }
        for (file, fam) in [("kernel-ipv4.json", "-4"), ("kernel-ipv6.json", "-6")] {
            out.push((
                file.to_owned(),
                docker_exec(&self.container, &["ip", "-j", fam, "route"], TIMEOUT)
                    .await
                    .map(|o| o.stdout),
            ));
        }
        out
    }
}

/// `show version`: the first line, e.g. `FRRouting 10.7.1 (router) on ...`.
///
/// # Errors
///
/// When the output does not name `FRRouting`.
pub fn parse_version(raw: &str) -> Result<String, String> {
    raw.lines()
        .map(str::trim)
        .find(|l| l.starts_with("FRRouting "))
        .map(|l| l.split(" (").next().unwrap_or(l).to_owned())
        .ok_or_else(|| "show version: no FRRouting line".to_owned())
}

/// `show bgp summary json`: the state of `peer` in each family it is
/// configured for.
///
/// # Errors
///
/// When the output is not the expected JSON object.
pub fn parse_summary(raw: &str, peer: IpAddr) -> Result<BTreeMap<Family, String>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("bgp summary: not JSON: {e}"))?;
    let obj = v.as_object().ok_or("bgp summary: not an object")?;
    let mut states = BTreeMap::new();
    for (key, family) in [("ipv4Unicast", Family::Ipv4), ("ipv6Unicast", Family::Ipv6)] {
        let Some(afi) = obj.get(key) else { continue };
        let peers = afi
            .get("peers")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("bgp summary: {key} has no peers object"))?;
        if let Some(p) = peers.get(&peer.to_string()) {
            let state = p
                .get("state")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("bgp summary: {key} peer {peer} has no state"))?;
            states.insert(family, state.to_owned());
        }
    }
    Ok(states)
}

/// `show bgp neighbors <peer> json`: which session the router has with `peer`.
///
/// # Errors
///
/// When the output does not describe `peer` with every field the identity
/// needs.
pub fn parse_neighbor(raw: &str, peer: IpAddr) -> Result<SessionIdentity, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("bgp neighbor: not JSON: {e}"))?;
    let n = v
        .get(peer.to_string())
        .ok_or_else(|| format!("bgp neighbor: no entry for {peer}"))?;
    let str_field = |k: &str| {
        n.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("bgp neighbor: no {k}"))
    };
    let num = |k: &str| {
        n.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("bgp neighbor: no {k}"))
    };
    let state = str_field("bgpState")?;
    let established = state == "Established";
    let port = |k: &str| -> Result<u16, String> {
        if !established {
            return Ok(0);
        }
        u16::try_from(num(k)?).map_err(|_| format!("bgp neighbor: {k} out of range"))
    };
    Ok(SessionIdentity {
        established_count: num("connectionsEstablished")?,
        local_port: port("portLocal")?,
        remote_port: port("portForeign")?,
        uptime_secs: if established {
            num("bgpTimerUpMsec")? / 1000
        } else {
            0
        },
        state,
    })
}

/// `show bgp <afi> unicast <prefix> json`: the best path, or `None` when the
/// prefix is not in the table.
///
/// # Errors
///
/// When the output is neither an absent-prefix answer nor a well-formed
/// table entry for exactly `prefix`.
pub fn parse_bgp_prefix(raw: &str, prefix: Prefix) -> Result<Option<BgpRoute>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("bgp prefix: not JSON: {e}"))?;
    let obj = v.as_object().ok_or("bgp prefix: not an object")?;
    // FRR answers an absent prefix with `{}`, or with only a "warning".
    if obj.is_empty() || (obj.len() == 1 && obj.contains_key("warning")) {
        return Ok(None);
    }
    let shown = obj
        .get("prefix")
        .and_then(Value::as_str)
        .ok_or("bgp prefix: no prefix field")?;
    if shown != prefix.to_string() {
        // `show bgp ... <prefix>` without `exact` could name a covering
        // prefix; this one is asked for exactly, so anything else is wrong.
        return Err(format!("bgp prefix: asked for {prefix}, got {shown}"));
    }
    let paths = obj
        .get("paths")
        .and_then(Value::as_array)
        .ok_or("bgp prefix: no paths array")?;
    let Some(best) = paths.iter().find(|p| {
        p.get("bestpath")
            .and_then(|b| b.get("overall"))
            .and_then(Value::as_bool)
            == Some(true)
    }) else {
        // Paths but none best: report the first, marked not best.
        return paths.first().map(|p| parse_path(p, false)).transpose();
    };
    parse_path(best, true).map(Some)
}

fn parse_path(p: &Value, best: bool) -> Result<BgpRoute, String> {
    let mut as_path = Vec::new();
    let mut non_sequence = false;
    if let Some(segments) = p
        .get("aspath")
        .and_then(|a| a.get("segments"))
        .and_then(Value::as_array)
    {
        for s in segments {
            if s.get("type").and_then(Value::as_str) != Some("as-sequence") {
                non_sequence = true;
            }
            for asn in s
                .get("list")
                .and_then(Value::as_array)
                .ok_or("bgp path: segment without list")?
            {
                let n = asn.as_u64().ok_or("bgp path: AS is not a number")?;
                as_path.push(u32::try_from(n).map_err(|_| "bgp path: AS out of range")?);
            }
        }
    } else if p.get("aspath").is_none() {
        return Err("bgp path: no aspath".to_owned());
    }
    let communities = match p.get("community") {
        None => Vec::new(),
        Some(c) => c
            .get("list")
            .and_then(Value::as_array)
            .ok_or("bgp path: community without list")?
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "bgp path: community is not a string".to_owned())
            })
            .collect::<Result<_, _>>()?,
    };
    let next_hops = p
        .get("nexthops")
        .and_then(Value::as_array)
        .ok_or("bgp path: no nexthops")?
        .iter()
        .filter_map(|n| n.get("ip").and_then(Value::as_str))
        .map(|s| {
            s.parse::<IpAddr>()
                .map_err(|e| format!("bgp path: next hop {s}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let valid = p.get("valid").and_then(Value::as_bool) == Some(true);
    let peer = p
        .get("peer")
        .and_then(|x| x.get("peerId"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok());
    Ok(BgpRoute {
        as_path,
        as_path_has_non_sequence: non_sequence,
        communities,
        next_hops,
        valid,
        best,
        peer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/frr-10.7.1");

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()
    }

    fn host(s: &str) -> Prefix {
        Prefix::host(s.parse().unwrap())
    }

    #[test]
    fn summary_gives_each_family_state() {
        let s = parse_summary(
            &fixture("summary-established.json"),
            "198.51.100.2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            s.get(&Family::Ipv4).map(String::as_str),
            Some("Established")
        );
        assert_eq!(
            s.get(&Family::Ipv6).map(String::as_str),
            Some("Established")
        );
        let other = parse_summary(
            &fixture("summary-established.json"),
            "198.51.100.9".parse().unwrap(),
        )
        .unwrap();
        assert!(other.is_empty());
        assert!(parse_summary("% Unknown command", "198.51.100.2".parse().unwrap()).is_err());
    }

    #[test]
    fn neighbor_identity_tells_one_session_from_the_next() {
        let peer = "198.51.100.2".parse().unwrap();
        let before = parse_neighbor(&fixture("neighbor-before.json"), peer).unwrap();
        let after = parse_neighbor(&fixture("neighbor-after-reset.json"), peer).unwrap();
        assert_eq!(before.state, "Established");
        assert_eq!(before.established_count, 1);
        assert_eq!((before.local_port, before.remote_port), (34678, 179));
        assert_eq!(after.established_count, 2);
        let same = crate::router::check_continuity(&before, &before, Frr::is_established);
        assert!(same.is_ok());
        let reset =
            crate::router::check_continuity(&before, &after, Frr::is_established).unwrap_err();
        assert!(reset.contains("re-established"), "{reset}");
        assert!(reset.contains("another TCP connection"), "{reset}");
        assert!(
            parse_neighbor(
                &fixture("neighbor-before.json"),
                "198.51.100.9".parse().unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn a_blocked_prefix_reads_path_community_and_next_hop() {
        let r = parse_bgp_prefix(&fixture("bgp-v4-present.json"), host("203.0.113.10"))
            .unwrap()
            .unwrap();
        assert_eq!(r.as_path, vec![64496]);
        assert_eq!(r.communities, vec!["64496:666".to_owned()]);
        assert_eq!(r.next_hops, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert!(r.valid && r.best);
        let r = parse_bgp_prefix(&fixture("bgp-v6-present.json"), host("2001:db8:200::10"))
            .unwrap()
            .unwrap();
        assert_eq!(
            r.next_hops,
            vec!["2001:db8:ffff::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn an_absent_prefix_is_none_and_a_different_one_is_an_error() {
        assert_eq!(
            parse_bgp_prefix(&fixture("bgp-v4-absent.json"), host("203.0.113.10")).unwrap(),
            None
        );
        assert!(parse_bgp_prefix(&fixture("bgp-v4-present.json"), host("203.0.113.11")).is_err());
        assert!(parse_bgp_prefix("", host("203.0.113.10")).is_err());
        assert!(parse_bgp_prefix("[]", host("203.0.113.10")).is_err());
    }

    #[test]
    fn version_is_the_frrouting_line() {
        assert_eq!(
            parse_version("\nFRRouting 10.7.1 (router) on Linux(6.1).\nCopyright\n").unwrap(),
            "FRRouting 10.7.1"
        );
        assert!(parse_version("bash: vtysh: not found").is_err());
    }
}
