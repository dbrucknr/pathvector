//! Counting and logging the routes RFC 9234 §5 keeps from a peer or from the
//! Loc-RIB.
//!
//! Two rules drop a route because of its `ONLY_TO_CUSTOMER` (OTC) attribute
//! and are counted here:
//!
//! - **Ingress** (§5 ingress 1 and 2): a route from a Customer or RS-Client
//!   with an OTC, or from a Peer with an OTC that is not the Peer's AS, is a
//!   leak and is ineligible. `ironbgpd_bgp_otc_leak_rejected_total{peer, afi}`,
//!   whether the import policy's leak term or a BLACKHOLE agreement's leak
//!   guard (`daemon/blackhole.rs`) refused it.
//! - **Egress from a confederation** (§5): "on egress from the AS Confederation,
//!   an UPDATE MUST NOT contain an OTC Attribute with a value corresponding to
//!   any Member-AS Number other than the AS Confederation Identifier".
//!   `ironbgpd_bgp_otc_egress_blocked_total{peer, afi, reason="member_as"}`.
//!
//! Each is counted every time the rule decides a route: an UPDATE, a re-run of
//! import policy, or an applied export decision (a later change or a table
//! walk), so a count is of decisions, not distinct prefixes. Egress rule 2 (an
//! OTC route is not sent to a Provider, Peer or RS) is an export-policy term,
//! and export policy also runs for read-only management queries, so it is not
//! counted here. `peer` is the peer the route
//! came from (ingress) or was not sent to (egress).
//!
//! Each (peer, afi, rule) logs its first drop at WARN, then at most one summary
//! per [`SUMMARY_INTERVAL`] with the number since the last line. The limiter's
//! entries are bounded by peers × 2 families × 2 rules.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ironbgp_policy::{BgpRoute, Condition};
use ironbgp_types::Asn;

/// How often a continuing run of one kind of drop is summarised in the log.
pub(crate) const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// The RFC 9234 §5 rule that dropped a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum OtcDrop {
    /// Ingress 1 or 2: a leak.
    IngressLeak,
    /// Egress from a confederation with a Member-AS OTC.
    MemberAs,
}

impl OtcDrop {
    fn reason(self) -> &'static str {
        match self {
            Self::IngressLeak => "leak",
            Self::MemberAs => "member_as",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::IngressLeak => {
                "route leak: rejecting a route whose ONLY_TO_CUSTOMER attribute this \
                 peer's Role does not allow (RFC 9234 section 5, ingress)"
            }
            Self::MemberAs => {
                "not advertising a route out of the confederation: its ONLY_TO_CUSTOMER \
                 is a Member-AS Number, not the AS Confederation Identifier \
                 (RFC 9234 section 5)"
            }
        }
    }
}

/// What to log for one drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLine {
    First,
    Summary { since_last: u64 },
    Quiet,
}

#[derive(Debug)]
struct Pending {
    logged_at: Instant,
    since_last: u64,
}

type Key = (IpAddr, &'static str, OtcDrop);

#[derive(Debug, Default)]
struct DropLog {
    pending: HashMap<Key, Pending>,
}

impl DropLog {
    fn record(&mut self, key: Key, now: Instant) -> LogLine {
        let Some(p) = self.pending.get_mut(&key) else {
            self.pending.insert(
                key,
                Pending {
                    logged_at: now,
                    since_last: 0,
                },
            );
            return LogLine::First;
        };
        p.since_last += 1;
        if now.saturating_duration_since(p.logged_at) < SUMMARY_INTERVAL {
            return LogLine::Quiet;
        }
        let line = LogLine::Summary {
            since_last: p.since_last,
        };
        p.logged_at = now;
        p.since_last = 0;
        line
    }
}

static LOG: Mutex<Option<DropLog>> = Mutex::new(None);

/// Counts one drop of `prefix` by `rule` for `peer` and `afi` (`ipv4` or
/// `ipv6`), and logs it if the limiter allows. `otc` is the route's OTC value.
pub(crate) fn report(
    peer: IpAddr,
    afi: &'static str,
    rule: OtcDrop,
    prefix: &dyn std::fmt::Display,
    otc: Option<Asn>,
) {
    if rule == OtcDrop::IngressLeak {
        crate::metrics::on_otc_leak_rejected(peer, afi);
    } else {
        crate::metrics::on_otc_egress_blocked(peer, afi, rule.reason());
    }
    let line = LOG
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(DropLog::default)
        .record((peer, afi, rule), Instant::now());
    let otc = otc.map(Asn::as_u32);
    match line {
        LogLine::First => tracing::warn!(
            %peer,
            afi,
            reason = rule.reason(),
            %prefix,
            otc,
            "{}; further drops for this peer, family and reason are summarised at \
             most every {}s",
            rule.message(),
            SUMMARY_INTERVAL.as_secs()
        ),
        LogLine::Summary { since_last } => tracing::warn!(
            %peer,
            afi,
            reason = rule.reason(),
            count = since_last,
            %prefix,
            otc,
            "{} (count since the last line)",
            rule.message()
        ),
        LogLine::Quiet => {}
    }
}

/// A policy condition that reports each route it matches as a drop.
///
/// Wraps the RFC 9234 condition of a term whose action is `Reject`, so a match
/// is the drop and the condition stays the one oracle of the rule. Install it
/// as the first term that can reject for that reason, so that a match is
/// always followed by its `Reject`.
pub(crate) struct Counted<C> {
    inner: C,
    peer: IpAddr,
    afi: &'static str,
    rule: OtcDrop,
}

impl<C> Counted<C> {
    pub(crate) fn new(inner: C, peer: IpAddr, afi: &'static str, rule: OtcDrop) -> Self {
        Self {
            inner,
            peer,
            afi,
            rule,
        }
    }
}

impl<R: BgpRoute, C: Condition<R>> Condition<R> for Counted<C> {
    fn matches(&self, route: &R) -> bool {
        let matched = self.inner.matches(route);
        if matched {
            report(self.peer, self.afi, self.rule, &route.nlri(), route.otc());
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));

    #[test]
    fn the_first_drop_is_logged_then_one_summary_per_interval() {
        let mut log = DropLog::default();
        let key = (PEER, "ipv4", OtcDrop::MemberAs);
        let t0 = Instant::now();
        assert_eq!(log.record(key, t0), LogLine::First);
        assert_eq!(log.record(key, t0), LogLine::Quiet);
        assert_eq!(
            log.record(
                key,
                t0 + SUMMARY_INTERVAL.saturating_sub(Duration::from_millis(1))
            ),
            LogLine::Quiet
        );
        assert_eq!(
            log.record(key, t0 + SUMMARY_INTERVAL),
            LogLine::Summary { since_last: 3 }
        );
        assert_eq!(log.record(key, t0 + SUMMARY_INTERVAL), LogLine::Quiet);
    }

    #[test]
    fn each_peer_family_and_rule_is_limited_on_its_own() {
        let mut log = DropLog::default();
        let t0 = Instant::now();
        assert_eq!(
            log.record((PEER, "ipv4", OtcDrop::MemberAs), t0),
            LogLine::First
        );
        assert_eq!(
            log.record((PEER, "ipv6", OtcDrop::MemberAs), t0),
            LogLine::First
        );
        assert_eq!(
            log.record((PEER, "ipv4", OtcDrop::IngressLeak), t0),
            LogLine::First
        );
        let other = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(
            log.record((other, "ipv4", OtcDrop::MemberAs), t0),
            LogLine::First
        );
    }
}
