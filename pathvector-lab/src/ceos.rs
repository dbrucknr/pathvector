//! The Arista cEOS receiver adapter: `Cli -c '<show> | json'` for the BGP
//! table and sessions, and the container's Linux kernel for the FIB (cEOS-lab
//! forwards in software through the kernel of its network namespace).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use crate::exec::{docker_exec, now};
use crate::kernel::parse_ip_route_json;
use crate::router::{BgpRoute, Family, KernelRoute, Observed, Prefix, Receiver, SessionIdentity};

const TIMEOUT: Duration = Duration::from_secs(20);

/// A cEOS router in a running lab, addressed by its container name.
pub struct Ceos {
    pub container: String,
}

impl Ceos {
    async fn cli(&self, command: &str) -> Result<(String, f64), String> {
        let o = docker_exec(
            &self.container,
            &["Cli", "-p", "15", "-c", command],
            TIMEOUT,
        )
        .await?;
        Ok((o.stdout, now()))
    }
}

impl Receiver for Ceos {
    async fn version(&self) -> Result<Observed<String>, String> {
        let (raw, at) = self.cli("show version | json").await?;
        let value = parse_version(&raw)?;
        Ok(Observed { value, raw, at })
    }

    async fn session(&self, peer: IpAddr) -> Result<Observed<BTreeMap<Family, String>>, String> {
        let (v4, at) = self.cli("show ip bgp summary | json").await?;
        let (v6, _) = self.cli("show ipv6 bgp summary | json").await?;
        let mut value = BTreeMap::new();
        if let Some(s) = parse_summary(&v4, peer)? {
            value.insert(Family::Ipv4, s);
        }
        if let Some(s) = parse_summary(&v6, peer)? {
            value.insert(Family::Ipv6, s);
        }
        Ok(Observed {
            value,
            raw: format!("{v4}\n{v6}"),
            at,
        })
    }

    fn is_established(state: &str) -> bool {
        state == "Established"
    }

    async fn session_identity(&self, peer: IpAddr) -> Result<Observed<SessionIdentity>, String> {
        let (raw, at) = self
            .cli(&format!("show ip bgp neighbors {peer} | json"))
            .await?;
        let value = parse_neighbor(&raw, peer)?;
        Ok(Observed { value, raw, at })
    }

    async fn bgp_route(&self, prefix: Prefix) -> Result<Observed<Option<BgpRoute>>, String> {
        let afi = match prefix.family() {
            Family::Ipv4 => "ip",
            Family::Ipv6 => "ipv6",
        };
        let (raw, at) = self
            .cli(&format!("show {afi} bgp {prefix} detail | json"))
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
            ("bgp-summary-ipv4.json", "show ip bgp summary | json"),
            ("bgp-summary-ipv6.json", "show ipv6 bgp summary | json"),
            ("bgp-neighbors.json", "show ip bgp neighbors | json"),
            ("bgp-ipv4.json", "show ip bgp | json"),
            ("bgp-ipv6.json", "show ipv6 bgp | json"),
            ("route-ipv4.json", "show ip route | json"),
            ("route-ipv6.json", "show ipv6 route | json"),
            ("version.json", "show version | json"),
        ] {
            out.push((file.to_owned(), self.cli(cmd).await.map(|(s, _)| s)));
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

fn json(raw: &str, what: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|e| format!("{what}: not JSON: {e}"))
}

/// `show version | json`: `cEOS <version>`.
///
/// # Errors
///
/// When the output has no version.
pub fn parse_version(raw: &str) -> Result<String, String> {
    let v = json(raw, "show version")?;
    let ver = v
        .get("version")
        .and_then(Value::as_str)
        .ok_or("show version: no version")?;
    let model = v.get("modelName").and_then(Value::as_str).unwrap_or("EOS");
    Ok(format!("{model} {ver}"))
}

/// `show ip[v6] bgp summary | json`: the state of `peer`, or `None` if the
/// family has no such neighbour.
///
/// # Errors
///
/// When the output is not the expected JSON.
pub fn parse_summary(raw: &str, peer: IpAddr) -> Result<Option<String>, String> {
    let v = json(raw, "bgp summary")?;
    let peers = v
        .get("vrfs")
        .and_then(|x| x.get("default"))
        .and_then(|x| x.get("peers"))
        .and_then(Value::as_object)
        .ok_or("bgp summary: no vrfs.default.peers")?;
    match peers.get(&peer.to_string()) {
        None => Ok(None),
        Some(p) => p
            .get("peerState")
            .and_then(Value::as_str)
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| format!("bgp summary: peer {peer} has no peerState")),
    }
}

/// `show ip bgp neighbors <peer> | json`: which session the router has with
/// `peer`.
///
/// # Errors
///
/// When the output does not describe `peer` with every field the identity
/// needs.
pub fn parse_neighbor(raw: &str, peer: IpAddr) -> Result<SessionIdentity, String> {
    let v = json(raw, "bgp neighbor")?;
    let list = v
        .get("vrfs")
        .and_then(|x| x.get("default"))
        .and_then(|x| x.get("peerList"))
        .and_then(Value::as_array)
        .ok_or("bgp neighbor: no vrfs.default.peerList")?;
    let want = peer.to_string();
    let n = list
        .iter()
        .find(|p| p.get("peerAddress").and_then(Value::as_str) == Some(want.as_str()))
        .ok_or_else(|| format!("bgp neighbor: no entry for {peer}"))?;
    let num = |k: &str| {
        n.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("bgp neighbor: no {k}"))
    };
    let state = n
        .get("state")
        .and_then(Value::as_str)
        .ok_or("bgp neighbor: no state")?
        .to_owned();
    let established = state == "Established";
    let port = |k: &str| -> Result<u16, String> {
        if !established {
            return Ok(0);
        }
        u16::try_from(num(k)?).map_err(|_| format!("bgp neighbor: {k} out of range"))
    };
    Ok(SessionIdentity {
        established_count: num("establishedTransitions")?,
        local_port: port("localPort")?,
        remote_port: port("remotePort")?,
        uptime_secs: if established {
            num("establishedTime")?
        } else {
            0
        },
        state,
    })
}

/// `show ip[v6] bgp <prefix> detail | json`: the active path, or `None` when
/// the prefix is not in the table.
///
/// # Errors
///
/// When the output is not a well-formed answer for exactly `prefix`.
pub fn parse_bgp_prefix(raw: &str, prefix: Prefix) -> Result<Option<BgpRoute>, String> {
    let v = json(raw, "bgp prefix")?;
    let entries = v
        .get("vrfs")
        .and_then(|x| x.get("default"))
        .and_then(|x| x.get("bgpRouteEntries"))
        .and_then(Value::as_object)
        .ok_or("bgp prefix: no vrfs.default.bgpRouteEntries")?;
    if entries.is_empty() {
        return Ok(None);
    }
    let key = prefix.to_string();
    let Some(entry) = entries.get(&key) else {
        let keys: Vec<&String> = entries.keys().collect();
        return Err(format!("bgp prefix: asked for {key}, got {keys:?}"));
    };
    let paths = entry
        .get("bgpRoutePaths")
        .and_then(Value::as_array)
        .ok_or("bgp prefix: no bgpRoutePaths")?;
    let active = paths.iter().find(|p| {
        p.get("routeType")
            .and_then(|t| t.get("active"))
            .and_then(Value::as_bool)
            == Some(true)
    });
    let (path, best) = match active {
        Some(p) => (p, true),
        None => match paths.first() {
            Some(p) => (p, false),
            None => return Ok(None),
        },
    };
    parse_path(path, best).map(Some)
}

fn parse_path(p: &Value, best: bool) -> Result<BgpRoute, String> {
    let as_path_str = p
        .get("asPathEntry")
        .and_then(|a| a.get("asPath"))
        .and_then(Value::as_str)
        .ok_or("bgp path: no asPathEntry.asPath")?;
    // EOS prints an AS_SET in braces and a confederation segment in
    // parentheses; "i", "e" or "?" may end the string as the origin.
    let non_sequence = as_path_str.contains(['{', '}', '(', ')', '[', ']']);
    let mut as_path = Vec::new();
    for tok in as_path_str.split(|c: char| c.is_whitespace() || "{}()[],".contains(c)) {
        if tok.is_empty() || matches!(tok, "i" | "e" | "?") {
            continue;
        }
        as_path.push(
            tok.parse::<u32>()
                .map_err(|e| format!("bgp path: AS_PATH token {tok:?}: {e}"))?,
        );
    }
    let communities = match p.get("routeDetail").and_then(|d| d.get("communityList")) {
        None => {
            if p.get("routeDetail").is_none() {
                return Err("bgp path: no routeDetail (was `detail` asked for?)".into());
            }
            Vec::new()
        }
        Some(c) => c
            .as_array()
            .ok_or("bgp path: communityList is not a list")?
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "bgp path: community is not a string".to_owned())
            })
            .collect::<Result<_, _>>()?,
    };
    let next_hop = p
        .get("nextHop")
        .and_then(Value::as_str)
        .ok_or("bgp path: no nextHop")?;
    let next_hops = vec![
        next_hop
            .parse::<IpAddr>()
            .map_err(|e| format!("bgp path: next hop {next_hop}: {e}"))?,
    ];
    let valid = p
        .get("routeType")
        .and_then(|t| t.get("valid"))
        .and_then(Value::as_bool)
        == Some(true);
    let peer = p
        .get("peerEntry")
        .and_then(|x| x.get("peerAddr"))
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

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ceos-4.32.0F");

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()
    }

    fn host(s: &str) -> Prefix {
        Prefix::host(s.parse().unwrap())
    }

    fn set_as_path(v: &mut Value, s: &str) {
        v["vrfs"]["default"]["bgpRouteEntries"]["203.0.113.10/32"]["bgpRoutePaths"][0]["asPathEntry"]
            ["asPath"] = Value::from(s);
    }

    #[test]
    fn summary_gives_the_peer_state() {
        let peer = "198.51.100.2".parse().unwrap();
        assert_eq!(
            parse_summary(&fixture("summary-ipv4.json"), peer)
                .unwrap()
                .as_deref(),
            Some("Established")
        );
        assert_eq!(
            parse_summary(&fixture("summary-ipv6.json"), peer)
                .unwrap()
                .as_deref(),
            Some("Established")
        );
        let other = "198.51.100.9".parse().unwrap();
        assert_eq!(
            parse_summary(&fixture("summary-ipv4.json"), other).unwrap(),
            None
        );
        assert!(parse_summary("% Invalid input", peer).is_err());
    }

    #[test]
    fn a_blocked_prefix_reads_path_community_and_next_hop() {
        let r = parse_bgp_prefix(&fixture("bgp-v4-present.json"), host("203.0.113.10"))
            .unwrap()
            .unwrap();
        assert_eq!(r.as_path, vec![64496]);
        assert!(!r.as_path_has_non_sequence);
        assert_eq!(r.communities, vec!["64496:666".to_owned()]);
        assert_eq!(r.next_hops, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(r.peer, Some("198.51.100.2".parse().unwrap()));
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
    }

    #[test]
    fn as_path_sets_are_flagged_and_garbage_is_an_error() {
        let mut v: Value = serde_json::from_str(&fixture("bgp-v4-present.json")).unwrap();
        set_as_path(&mut v, "64496 {64500,64501}");
        let r = parse_bgp_prefix(&v.to_string(), host("203.0.113.10"))
            .unwrap()
            .unwrap();
        assert!(r.as_path_has_non_sequence);
        set_as_path(&mut v, "garbage");
        assert!(parse_bgp_prefix(&v.to_string(), host("203.0.113.10")).is_err());
    }

    #[test]
    fn neighbor_identity_tells_one_session_from_the_next() {
        let peer = "198.51.100.2".parse().unwrap();
        let before = parse_neighbor(&fixture("neighbor-before.json"), peer).unwrap();
        let after = parse_neighbor(&fixture("neighbor-after-reset.json"), peer).unwrap();
        assert_eq!(before.state, "Established");
        assert_eq!(before.established_count, 1);
        assert_eq!((before.local_port, before.remote_port), (35539, 179));
        assert_eq!(after.established_count, 2);
        assert!(crate::router::check_continuity(&before, &before, Ceos::is_established).is_ok());
        let reset =
            crate::router::check_continuity(&before, &after, Ceos::is_established).unwrap_err();
        assert!(reset.contains("re-established"), "{reset}");
    }

    #[test]
    fn version_names_the_model() {
        assert!(
            parse_version(&fixture("version.json"))
                .unwrap()
                .starts_with("cEOSLab 4.32.0F")
        );
    }
}
