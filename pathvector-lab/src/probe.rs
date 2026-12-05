//! Reading the probe stream (`lab/*/hosts/probe.py`) and judging it.
//!
//! The sender logs every datagram it sends; the sink logs every one it
//! receives. Both use the host clock, which every container shares, so a
//! probe's send and receive times compare directly with the runner's RPC
//! times. A probe is delivered if the sink logged its (dst, seq).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct Line {
    event: String,
    dst: Option<String>,
    seq: Option<u64>,
    t: f64,
    t_sent: Option<f64>,
}

/// One probe sent to one destination.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Probe {
    pub seq: u64,
    pub sent: f64,
    /// When the sink received it, if it did.
    pub received: Option<f64>,
}

/// The probe streams of a run, per destination, in send order.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Streams {
    pub by_dst: BTreeMap<String, Vec<Probe>>,
    pub send_errors: usize,
    pub sender_started: bool,
    pub sender_stopped: bool,
    pub sink_started: bool,
    pub sink_stopped: bool,
    /// Datagrams the sink could not decode, or for a (dst, seq) never sent.
    pub unexpected: usize,
}

/// Parses the sender's and sink's logs. Every line must parse.
///
/// # Errors
///
/// On the first line of either log that is not a probe record.
///
/// # Panics
///
/// Never: a received probe is looked up only under a key it was indexed by.
pub fn parse(sent_log: &str, recv_log: &str) -> Result<Streams, String> {
    let mut s = Streams::default();
    let mut index: HashMap<(String, u64), usize> = HashMap::new();
    for (n, raw) in sent_log.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let l: Line =
            serde_json::from_str(raw).map_err(|e| format!("sender log line {}: {e}", n + 1))?;
        match l.event.as_str() {
            "start" => s.sender_started = true,
            "stop" => s.sender_stopped = true,
            "send_error" => s.send_errors += 1,
            "sent" => {
                let dst = l
                    .dst
                    .ok_or_else(|| format!("sender log line {}: no dst", n + 1))?;
                let seq = l
                    .seq
                    .ok_or_else(|| format!("sender log line {}: no seq", n + 1))?;
                let v = s.by_dst.entry(dst.clone()).or_default();
                index.insert((dst, seq), v.len());
                v.push(Probe {
                    seq,
                    sent: l.t,
                    received: None,
                });
            }
            other => return Err(format!("sender log line {}: event {other:?}", n + 1)),
        }
    }
    for (n, raw) in recv_log.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let l: Line =
            serde_json::from_str(raw).map_err(|e| format!("sink log line {}: {e}", n + 1))?;
        match l.event.as_str() {
            "start" => s.sink_started = true,
            "stop" => s.sink_stopped = true,
            "tcp_accept" => {}
            "recv_garbage" => s.unexpected += 1,
            "recv" => {
                let (Some(dst), Some(seq), Some(_)) = (l.dst, l.seq, l.t_sent) else {
                    return Err(format!("sink log line {}: incomplete recv", n + 1));
                };
                match index.get(&(dst.clone(), seq)) {
                    Some(&i) => {
                        let p = &mut s.by_dst.get_mut(&dst).expect("indexed")[i];
                        if p.received.is_none() {
                            p.received = Some(l.t);
                        }
                    }
                    None => s.unexpected += 1,
                }
            }
            other => return Err(format!("sink log line {}: event {other:?}", n + 1)),
        }
    }
    Ok(s)
}

/// How a block window looked from the probes to the target.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlockWindow {
    /// Probes sent in the window.
    pub sent: usize,
    pub delivered: usize,
    /// Send time of the first lost probe, minus the RPC time: an upper bound
    /// on when the block took effect.
    pub effective_within: Option<f64>,
    /// Probes delivered after the first loss in the window.
    pub delivered_after_block: usize,
}

/// Judges the target probes sent in `[rpc, until)`, where `rpc` is when the
/// block was requested and `until` when the withdrawal was.
#[must_use]
pub fn block_window(probes: &[Probe], rpc: f64, until: f64) -> BlockWindow {
    let window: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.sent >= rpc && p.sent < until)
        .collect();
    let first_lost = window.iter().position(|p| p.received.is_none());
    BlockWindow {
        sent: window.len(),
        delivered: window.iter().filter(|p| p.received.is_some()).count(),
        effective_within: first_lost.map(|i| window[i].sent - rpc),
        delivered_after_block: first_lost.map_or(0, |i| {
            window[i..].iter().filter(|p| p.received.is_some()).count()
        }),
    }
}

/// How an unblock window looked from the probes to the target.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnblockWindow {
    pub sent: usize,
    /// Receive time of the first delivered probe, minus the RPC time.
    pub restored_within: Option<f64>,
    /// Probes lost after the first delivered one.
    pub lost_after_restore: usize,
}

/// Judges the target probes sent in `[rpc, until)`, where `rpc` is when the
/// withdrawal was requested and `until` the next block or the end.
#[must_use]
pub fn unblock_window(probes: &[Probe], rpc: f64, until: f64) -> UnblockWindow {
    let window: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.sent >= rpc && p.sent < until)
        .collect();
    let first = window.iter().position(|p| p.received.is_some());
    UnblockWindow {
        sent: window.len(),
        restored_within: first.and_then(|i| window[i].received.map(|r| r - rpc)),
        lost_after_restore: first.map_or(0, |i| {
            window[i..].iter().filter(|p| p.received.is_none()).count()
        }),
    }
}

/// Probes sent in `[from, until)` and how many were lost.
#[must_use]
pub fn losses(probes: &[Probe], from: f64, until: f64) -> (usize, usize) {
    let w = probes.iter().filter(|p| p.sent >= from && p.sent < until);
    let (mut sent, mut lost) = (0, 0);
    for p in w {
        sent += 1;
        if p.received.is_none() {
            lost += 1;
        }
    }
    (sent, lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Probes every 20 ms from t=0; `lost(t)` says which are lost.
    fn stream(n: u64, lost: impl Fn(f64) -> bool) -> Vec<Probe> {
        (0..n)
            .map(|seq| {
                #[allow(clippy::cast_precision_loss)]
                let sent = seq as f64 * 0.02;
                Probe {
                    seq,
                    sent,
                    received: (!lost(sent)).then_some(sent + 0.001),
                }
            })
            .collect()
    }

    #[test]
    fn a_clean_block_reports_when_it_took_effect() {
        // Block requested at 1.0, effective from 1.1, withdrawn at 3.0.
        let p = stream(200, |t| (1.1..3.0).contains(&t));
        let w = block_window(&p, 1.0, 3.0);
        assert_eq!(w.delivered_after_block, 0);
        let e = w.effective_within.unwrap();
        assert!((e - 0.1).abs() < 1e-9, "{e}");
    }

    #[test]
    fn a_probe_through_a_block_is_counted() {
        // One probe leaks at 2.0: the block was not continuous.
        let p = stream(200, |t| (1.1..3.0).contains(&t) && (t - 2.0).abs() > 1e-9);
        assert_eq!(block_window(&p, 1.0, 3.0).delivered_after_block, 1);
    }

    #[test]
    fn traffic_that_never_stops_has_no_effective_time() {
        let p = stream(200, |_| false);
        let w = block_window(&p, 1.0, 3.0);
        assert_eq!(w.effective_within, None);
        assert_eq!(w.delivered, w.sent);
    }

    #[test]
    fn an_empty_window_sent_nothing() {
        let w = block_window(&[], 1.0, 3.0);
        assert_eq!(w.sent, 0);
    }

    #[test]
    fn unblock_reports_restoration_and_later_losses() {
        let p = stream(300, |t| t < 3.2);
        let w = unblock_window(&p, 3.0, 6.0);
        let r = w.restored_within.unwrap();
        assert!((r - 0.201).abs() < 1e-6, "{r}");
        assert_eq!(w.lost_after_restore, 0);
        let p = stream(300, |t| t < 3.2 || (4.0..4.1).contains(&t));
        assert!(unblock_window(&p, 3.0, 6.0).lost_after_restore > 0);
        let p = stream(300, |_| true);
        assert_eq!(unblock_window(&p, 3.0, 6.0).restored_within, None);
    }

    #[test]
    fn logs_parse_and_match_by_destination_and_sequence() {
        let sent = r#"{"event":"start","rate":50,"dsts":["203.0.113.10"],"t":1.0}
{"event":"sent","dst":"203.0.113.10","seq":0,"t":1.0}
{"event":"sent","dst":"203.0.113.10","seq":1,"t":1.02}
{"event":"stop","t":1.05}
"#;
        let recv = r#"{"event":"start","port":9000,"tcp_port":9001,"t":0.5}
{"event":"recv","dst":"203.0.113.10","seq":1,"t_sent":1.02,"t":1.021}
{"event":"recv","dst":"203.0.113.10","seq":7,"t_sent":9.0,"t":9.0}
{"event":"stop","t":2.0}
"#;
        let s = parse(sent, recv).unwrap();
        let p = &s.by_dst["203.0.113.10"];
        assert_eq!(p[0].received, None);
        assert_eq!(p[1].received, Some(1.021));
        assert_eq!(s.unexpected, 1);
        assert!(s.sender_started && s.sender_stopped && s.sink_started && s.sink_stopped);
        assert!(parse("not json\n", "").is_err());
        assert!(parse("", r#"{"event":"mystery","t":1}"#).is_err());
    }
}
