#![no_main]
#![forbid(unsafe_code)]

// An UPDATE body from an untrusted peer, decoded at every negotiated ASN width
// and for every kind of neighbor, as the session does. Each result is judged
// against RFC 7606 by an oracle in this file that walks the raw bytes itself
// and never calls the decoder:
//
// - §3(b): "If the Withdrawn Routes Length or Total Attribute Length is too
//   large (i.e., if Withdrawn Routes Length + Total Attribute Length + 23
//   exceeds the message Length), then the Error Subcode MUST be set to
//   Malformed Attribute List" (a session reset).
// - §3(i), §5.3: a Withdrawn Routes or NLRI field with a prefix "greater than
//   32", or whose "last NLRI found exceeds the amount of unconsumed data", is
//   syntactically incorrect, and §3(j) leaves a session reset.
// - §4: an attribute that overruns the Total Attribute Length, or fewer than 3
//   (4 with Extended Length) octets left, is treat-as-withdraw "unless some
//   other, more severe error is encountered". "Only AS_PATH and
//   ATOMIC_AGGREGATE may validly have an attribute length of zero."
// - §3(g): a second MP_REACH_NLRI or MP_UNREACH_NLRI is a session reset; "all
//   the occurrences of the attribute other than the first one SHALL be
//   discarded".
// - §3(c): an Optional or Transitive bit in conflict with the attribute's
//   specification is treat-as-withdraw; §5.3 makes it an incorrect
//   multiprotocol attribute, so a session reset (§3(j)).
// - §7.1, §7.3, §7.4, §7.5, §7.8, §7.9, §7.10, §7.14, RFC 8092 §6 and RFC 9234
//   §5: the length (and for ORIGIN the value) that makes each attribute
//   malformed, and treat-as-withdraw for it; §7.6 attribute discard for
//   ATOMIC_AGGREGATE. §7.5, §7.9, §7.10: from an external neighbor LOCAL_PREF,
//   ORIGINATOR_ID and CLUSTER_LIST "SHALL be discarded"; a confederation
//   member is external for the last two only (ADR-059).
// - RFC 4271 §6.3, not amended: an unrecognized attribute with the Optional
//   bit clear is Unrecognized Well-known Attribute, a session reset.
// - §3(h): the strongest approach wins, and §5.2: an UPDATE with attributes
//   other than MP_UNREACH_NLRI and no reachable NLRI is a session reset for
//   any error other than attribute discard.
//
// - RFC 4760 §7, RFC 7606 §5.3 / §7.11: what makes an MP attribute's next hop
//   or NLRI incorrect depends on its AFI/SAFI. For a family whose encoding is
//   not implemented (anything but AFI 1 / 2 with SAFI 1 / 2) there is nothing
//   to judge them against, so a well-framed, well-flagged one is kept as its
//   family and never becomes an error: the daemon discards and counts it
//   (ADR-057).
//
// An UPDATE that decodes clean must decode again, equal, from its own
// encoding at the same width (RFC 4271 §5: attributes pass along unchanged).

use std::collections::BTreeMap;

use ironbgp_session::fsm::UpdateRecovery;
use ironbgp_session::message::{
    AsnWidth, AttributeErrorPolicy, BgpMessage, MAX_LEN, MAX_LEN_EXTENDED, MalformedUpdate,
    PathAttribute, UpdateMessage,
};
use ironbgp_types::PeerType;
use libfuzzer_sys::fuzz_target;

const HEADER_LEN: usize = 19;

const ORIGIN: u8 = 1;
const AS_PATH: u8 = 2;
const NEXT_HOP: u8 = 3;
const MED: u8 = 4;
const LOCAL_PREF: u8 = 5;
const ATOMIC_AGGREGATE: u8 = 6;
const AGGREGATOR: u8 = 7;
const COMMUNITY: u8 = 8;
const ORIGINATOR_ID: u8 = 9;
const CLUSTER_LIST: u8 = 10;
const MP_REACH: u8 = 14;
const MP_UNREACH: u8 = 15;
const EXT_COMMUNITY: u8 = 16;
const AS4_PATH: u8 = 17;
const AS4_AGGREGATOR: u8 = 18;
const LARGE_COMMUNITY: u8 = 32;
const OTC: u8 = 35;

/// (Optional, Transitive) as each attribute's own specification gives it:
/// RFC 4271 §5 (ORIGIN, AS_PATH, NEXT_HOP, LOCAL_PREF, ATOMIC_AGGREGATE
/// well-known; MULTI_EXIT_DISC optional non-transitive; AGGREGATOR optional
/// transitive), RFC 1997, RFC 4456 §8 (optional non-transitive), RFC 4760 §3
/// and §4 (optional non-transitive), RFC 4360 §2, RFC 6793 §3, RFC 8092 §3,
/// RFC 9234 §5 (optional transitive).
fn specified_flags(type_code: u8) -> Option<(bool, bool)> {
    match type_code {
        ORIGIN | AS_PATH | NEXT_HOP | LOCAL_PREF | ATOMIC_AGGREGATE => Some((false, true)),
        MED | ORIGINATOR_ID | CLUSTER_LIST | MP_REACH | MP_UNREACH => Some((true, false)),
        AGGREGATOR | COMMUNITY | EXT_COMMUNITY | AS4_PATH | AS4_AGGREGATOR | LARGE_COMMUNITY
        | OTC => Some((true, true)),
        _ => None,
    }
}

/// Whether the neighbor is external for this attribute (§7.5, §7.9, §7.10,
/// ADR-059).
fn external_for(type_code: u8, peer: PeerType) -> bool {
    match type_code {
        LOCAL_PREF => peer == PeerType::External,
        ORIGINATOR_ID | CLUSTER_LIST => {
            matches!(peer, PeerType::External | PeerType::ConfedMember)
        }
        _ => false,
    }
}

/// Weakest to strongest (§3(h)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Approach {
    Discard,
    Withdraw,
    Reset,
}

/// One attribute as the oracle framed it.
struct Attr<'a> {
    flags: u8,
    type_code: u8,
    value: &'a [u8],
}

/// What the oracle expects of one decode.
#[derive(Default)]
struct Expect {
    /// The message is structurally broken: `decode` must fail (§3(b), §3(i),
    /// §3(j)).
    structural: bool,
    /// The least approach the UPDATE must get.
    at_least: Option<Approach>,
    /// Why, for the panic message.
    why: Vec<String>,
    /// Type codes that must not appear in the decoded attributes.
    absent: Vec<u8>,
    /// Some reachable NLRI is in the classic NLRI field.
    classic_nlri: bool,
    /// Type codes framed, first instance only, in order.
    framed: Vec<u8>,
    /// The Withdrawn Routes and NLRI fields as this file reads them:
    /// (network address with trailing bits cleared, length). RFC 4271 §4.3:
    /// "the value of trailing bits is irrelevant".
    withdrawn: Vec<(u32, u8)>,
    announced: Vec<(u32, u8)>,
    /// The first instance of each attribute whose value this file can state
    /// exactly: (type code, value), for a clean decode to hold.
    values: Vec<(u8, Vec<u8>)>,
    /// A well-framed, well-flagged `MP_REACH_NLRI` / `MP_UNREACH_NLRI` of a
    /// family whose encoding is not implemented: (type code, AFI, SAFI,
    /// value). It must be kept as that family whatever else is wrong.
    other_family: Vec<(u8, u16, u8, Vec<u8>)>,
}

/// RFC 4760 §5 and RFC 2545: the families whose next-hop and NLRI encodings
/// the decoder implements.
fn implemented_family(afi: u16, safi: u8) -> bool {
    matches!(afi, 1 | 2) && matches!(safi, 1 | 2)
}

impl Expect {
    fn need(&mut self, approach: Approach, why: String) {
        if self.at_least.is_none_or(|a| a < approach) {
            self.at_least = Some(approach);
        }
        self.why.push(why);
    }
}

/// §5.3: a classic (IPv4 unicast) prefix list is syntactically correct.
fn prefixes_v4_ok(mut field: &[u8]) -> bool {
    while let Some((&len, rest)) = field.split_first() {
        if len > 32 {
            return false;
        }
        let octets = usize::from(len).div_ceil(8);
        if rest.len() < octets {
            return false;
        }
        field = &rest[octets..];
    }
    true
}

/// The prefixes of a field `prefixes_v4_ok` accepted.
fn prefixes_v4(mut field: &[u8]) -> Vec<(u32, u8)> {
    let mut out = Vec::new();
    while let Some((&len, rest)) = field.split_first() {
        let octets = usize::from(len).div_ceil(8);
        let mut addr = [0u8; 4];
        addr[..octets].copy_from_slice(&rest[..octets]);
        let keep = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
        out.push((u32::from_be_bytes(addr) & keep, len));
        field = &rest[octets..];
    }
    out
}

fn is_nonzero_multiple(len: usize, of: usize) -> bool {
    len != 0 && len % of == 0
}

fn oracle(body: &[u8], width: AsnWidth, peer: PeerType) -> Expect {
    let mut e = Expect::default();
    let total = body.len() + HEADER_LEN;
    if body.len() < 4 {
        e.structural = true;
        return e;
    }
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    // §3(b), stated as the clause does: + 23 against the message Length.
    if 2 + withdrawn_len + 2 > body.len() {
        e.structural = true;
        return e;
    }
    let attrs_len = usize::from(u16::from_be_bytes([
        body[2 + withdrawn_len],
        body[3 + withdrawn_len],
    ]));
    if withdrawn_len + attrs_len + 23 > total {
        e.structural = true;
        return e;
    }
    let withdrawn = &body[2..2 + withdrawn_len];
    let attrs = &body[4 + withdrawn_len..4 + withdrawn_len + attrs_len];
    let nlri = &body[4 + withdrawn_len + attrs_len..];
    if !prefixes_v4_ok(withdrawn) || !prefixes_v4_ok(nlri) {
        e.structural = true;
        return e;
    }
    e.classic_nlri = !nlri.is_empty();
    e.withdrawn = prefixes_v4(withdrawn);
    e.announced = prefixes_v4(nlri);

    // Frame the attributes (RFC 4271 §4.3), first instance of each type.
    let mut first: BTreeMap<u8, Attr<'_>> = BTreeMap::new();
    let mut rest = attrs;
    while !rest.is_empty() {
        let ext = rest[0] & 0x10 != 0;
        let head = if ext { 4 } else { 3 };
        if rest.len() < head {
            e.need(
                Approach::Withdraw,
                "§4: too few octets for an attribute".into(),
            );
            break;
        }
        let len = if ext {
            usize::from(u16::from_be_bytes([rest[2], rest[3]]))
        } else {
            usize::from(rest[2])
        };
        if rest.len() < head + len {
            e.need(
                Approach::Withdraw,
                "§4: attribute overruns the field".into(),
            );
            break;
        }
        let a = Attr {
            flags: rest[0],
            type_code: rest[1],
            value: &rest[head..head + len],
        };
        rest = &rest[head + len..];
        if first.contains_key(&a.type_code) {
            if matches!(a.type_code, MP_REACH | MP_UNREACH) {
                e.need(
                    Approach::Reset,
                    format!("§3(g): second attribute {}", a.type_code),
                );
            }
            continue;
        }
        e.framed.push(a.type_code);
        first.insert(a.type_code, a);
    }

    for a in first.values() {
        let t = a.type_code;
        let len = a.value.len();
        // Values a clean decode must hold as sent: flags as specified (or an
        // unrecognised optional attribute) and the length §7 requires.
        let exact = match specified_flags(t) {
            None => a.flags & 0x80 != 0,
            Some((o, tr)) => {
                (a.flags & 0x80 != 0) == o
                    && (a.flags & 0x40 != 0) == tr
                    && match t {
                        ORIGIN => len == 1 && a.value[0] <= 2,
                        NEXT_HOP | MED | OTC => len == 4,
                        LOCAL_PREF | ORIGINATOR_ID => len == 4 && !external_for(t, peer),
                        COMMUNITY => is_nonzero_multiple(len, 4),
                        _ => false,
                    }
            }
        };
        if exact {
            e.values.push((t, a.value.to_vec()));
        }
        let Some((optional, transitive)) = specified_flags(t) else {
            if a.flags & 0x80 == 0 {
                e.need(
                    Approach::Reset,
                    format!("RFC 4271 §6.3: unrecognized well-known {t}"),
                );
            }
            continue;
        };
        let flags_ok = (a.flags & 0x80 != 0) == optional && (a.flags & 0x40 != 0) == transitive;
        if external_for(t, peer) {
            // "SHALL be discarded": a well-formed one may reach the daemon,
            // which ignores it (crates/ironbgpd/src/daemon/route.rs); a
            // malformed one is never kept and never withdraws the UPDATE.
            let malformed = match t {
                LOCAL_PREF | ORIGINATOR_ID => len != 4,
                _ => !is_nonzero_multiple(len, 4),
            };
            if !flags_ok || malformed {
                e.absent.push(t);
            }
            continue;
        }
        if !flags_ok {
            match t {
                MP_REACH | MP_UNREACH => {
                    e.need(Approach::Reset, format!("§5.3: flags of {t}"));
                }
                ORIGIN | AS_PATH | NEXT_HOP | MED | LOCAL_PREF | COMMUNITY | EXT_COMMUNITY
                | LARGE_COMMUNITY | OTC | ORIGINATOR_ID | CLUSTER_LIST => {
                    e.need(Approach::Withdraw, format!("§3(c): flags of {t}"));
                    e.absent.push(t);
                }
                // §3(f) or the attribute's own specification may say
                // otherwise; only require that it is not taken as is.
                _ => e.absent.push(t),
            }
            continue;
        }
        if len == 0 && !matches!(t, AS_PATH | ATOMIC_AGGREGATE) {
            // §4: a syntax error. Never kept.
            e.absent.push(t);
        }
        if matches!(t, MP_REACH | MP_UNREACH) && len >= 3 {
            let afi = u16::from_be_bytes([a.value[0], a.value[1]]);
            let safi = a.value[2];
            // RFC 4760 §3: AFI, SAFI, next-hop length, next hop, Reserved.
            let framed = t == MP_UNREACH
                || (len >= 5 && 5 + usize::from(a.value[3]) <= len);
            if framed && !implemented_family(afi, safi) {
                e.other_family.push((t, afi, safi, a.value.to_vec()));
            }
        }
        let malformed_withdraw = match t {
            ORIGIN => len != 1 || a.value[0] > 2,
            NEXT_HOP | MED | LOCAL_PREF | ORIGINATOR_ID | OTC => len != 4,
            COMMUNITY | CLUSTER_LIST => !is_nonzero_multiple(len, 4),
            EXT_COMMUNITY => !is_nonzero_multiple(len, 8),
            LARGE_COMMUNITY => !is_nonzero_multiple(len, 12),
            MP_UNREACH => len < 3,
            MP_REACH => len < 5,
            _ => false,
        };
        if malformed_withdraw {
            if matches!(t, MP_REACH | MP_UNREACH) {
                e.need(Approach::Reset, format!("§5.3: length of {t}"));
            } else {
                e.need(Approach::Withdraw, format!("§7: length or value of {t}"));
                e.absent.push(t);
            }
        }
        match t {
            ATOMIC_AGGREGATE if len != 0 => e.absent.push(t),
            AGGREGATOR => {
                let want = if width == AsnWidth::Four { 8 } else { 6 };
                if len != want {
                    e.absent.push(t);
                }
            }
            _ => {}
        }
    }
    e
}

fn approach_of(m: &MalformedUpdate) -> Approach {
    if m.session_reset {
        Approach::Reset
    } else if m.treat_as_withdraw {
        Approach::Withdraw
    } else {
        Approach::Discard
    }
}

/// The attributes in type order, with only Optional and Transitive kept of
/// an unrecognised attribute's flags: an encoding may legitimately change the
/// rest. Extended Length describes the length field written and the low four
/// bits are unused, "zero when sent" (RFC 4271 §4.3); Partial is set by a
/// speaker passing an optional transitive attribute on (§5) and must be 0 on
/// any other (§4.3).
fn by_type(u: &UpdateMessage) -> Vec<PathAttribute> {
    let mut attrs: Vec<PathAttribute> = u
        .attributes
        .iter()
        .cloned()
        .map(|a| match a {
            PathAttribute::Unknown {
                flags,
                type_code,
                value,
            } => PathAttribute::Unknown {
                flags: flags & 0xc0,
                type_code,
                value,
            },
            other => other,
        })
        .collect();
    attrs.sort_by_key(PathAttribute::type_code);
    attrs
}

/// RFC 4271 §4.3 on what is sent: "The lower-order four bits of the
/// Attribute Flags octet are unused. They MUST be zero when sent", and "For
/// well-known attributes and for optional non-transitive attributes, the
/// Partial bit MUST be set to 0." Also that every attribute frames.
fn sent_flags_ok(msg: &[u8], ctx: &dyn Fn() -> String) {
    let body = &msg[HEADER_LEN..];
    let wl = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let al = usize::from(u16::from_be_bytes([body[2 + wl], body[3 + wl]]));
    let mut rest = &body[4 + wl..4 + wl + al];
    while !rest.is_empty() {
        let flags = rest[0];
        assert_eq!(
            flags & 0x0f,
            0,
            "unused flag bits sent in {:#04x}; {}",
            flags,
            ctx()
        );
        if flags & 0xc0 != 0xc0 {
            assert_eq!(flags & 0x20, 0, "Partial sent in {:#04x}; {}", flags, ctx());
        }
        let ext = flags & 0x10 != 0;
        let head = if ext { 4 } else { 3 };
        assert!(
            rest.len() >= head,
            "sent attribute list does not frame; {}",
            ctx()
        );
        let len = if ext {
            usize::from(u16::from_be_bytes([rest[2], rest[3]]))
        } else {
            usize::from(rest[2])
        };
        assert!(
            rest.len() >= head + len,
            "sent attribute overruns; {}",
            ctx()
        );
        rest = &rest[head + len..];
    }
}

fn check(body: &[u8], width: AsnWidth, peer: PeerType) {
    let total = body.len() + HEADER_LEN;
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&[0xff; 16]);
    buf.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    buf.push(2);
    buf.extend_from_slice(body);

    let e = oracle(body, width, peer);
    let ctx = || format!("width {width:?}, peer {peer:?}, body {body:02x?}");
    let decoded = BgpMessage::decode_with_limit_and_caps(&buf, MAX_LEN, width, peer);

    let (update, approach, malformed) = match decoded {
        Err(err) => {
            assert!(
                e.structural,
                "decode refused a structurally sound UPDATE ({err:?}); {}",
                ctx()
            );
            return;
        }
        Ok(_) if e.structural => panic!("a structurally broken UPDATE decoded; {}", ctx()),
        Ok(BgpMessage::Update(u)) => (u, None, None),
        Ok(BgpMessage::MalformedUpdate(m)) => {
            // The flags summarise the errors (§3(h) is applied to them).
            assert_eq!(
                m.session_reset,
                m.errors
                    .iter()
                    .any(|x| matches!(x.policy, AttributeErrorPolicy::SessionReset { .. })),
                "session_reset flag; {}",
                ctx()
            );
            assert_eq!(
                m.treat_as_withdraw,
                m.errors
                    .iter()
                    .any(|x| x.policy == AttributeErrorPolicy::TreatAsWithdraw),
                "treat_as_withdraw flag; {}",
                ctx()
            );
            assert!(
                !m.errors.is_empty(),
                "a malformed UPDATE with no error; {}",
                ctx()
            );
            (m.update.clone(), Some(approach_of(&m)), Some(m))
        }
        Ok(other) => panic!("an UPDATE decoded as {other:?}; {}", ctx()),
    };

    if let Some(least) = e.at_least {
        let got = approach.unwrap_or(Approach::Discard);
        assert!(
            approach.is_some() && got >= least,
            "RFC 7606 requires at least {least:?} ({:?}) but got {:?}; {}",
            e.why,
            approach,
            ctx()
        );
    }

    // RFC 4760 §7: an attribute of a family not implemented is kept as that
    // family, and is not itself an error of any kind.
    for (t, afi, safi, value) in &e.other_family {
        let kept = update.attributes.iter().any(|a| match (a, *t) {
            (PathAttribute::MpReachNlriUndecoded(mp), MP_REACH) => {
                mp.afi_safi.afi.as_u16() == *afi
                    && mp.afi_safi.safi.as_u8() == *safi
                    && mp.value == *value
            }
            (PathAttribute::MpUnreachNlri(mp), MP_UNREACH) => {
                mp.afi_safi.afi.as_u16() == *afi
                    && mp.afi_safi.safi.as_u8() == *safi
                    && mp.prefixes.is_empty()
            }
            _ => false,
        });
        assert!(
            kept,
            "attribute {t} of AFI {afi} SAFI {safi} was not kept as its family; {}",
            ctx()
        );
    }
    // With nothing else the oracle requires, and every MP attribute of such a
    // family, the decoder has no reason to reset the session.
    let mp_framed = e
        .framed
        .iter()
        .filter(|&&t| matches!(t, MP_REACH | MP_UNREACH))
        .count();
    if e.at_least.is_none() && mp_framed > 0 && mp_framed == e.other_family.len() {
        assert_ne!(
            approach,
            Some(Approach::Reset),
            "an attribute of a family not implemented reset the session: {:?}; {}",
            malformed.as_ref().map(|m| &m.errors),
            ctx()
        );
    }

    // §3(g): one instance of each attribute at most.
    let mut seen = [false; 256];
    for a in &update.attributes {
        let t = usize::from(a.type_code());
        assert!(!seen[t], "attribute {t} kept twice; {}", ctx());
        seen[t] = true;
    }
    for &t in &e.absent {
        // On a two-octet session AS4_* are merged into AS_PATH and
        // AGGREGATOR, never kept as themselves; that is checked below.
        assert!(
            !update.attributes.iter().any(|a| a.type_code() == t),
            "attribute {t} must be discarded or the UPDATE withdrawn, yet it was kept; {}",
            ctx()
        );
    }
    // RFC 6793 §4.1, §4.2.3: received UPDATEs never carry AS4_PATH or
    // AS4_AGGREGATOR as such.
    assert!(
        !update.attributes.iter().any(|a| matches!(
            a,
            PathAttribute::As4Path(_) | PathAttribute::As4Aggregator { .. }
        )),
        "an AS4_* attribute survived decoding; {}",
        ctx()
    );

    // The prefixes are the ones sent, in order (RFC 4271 §4.3).
    let as_pairs = |v: &[ironbgp_types::Nlri<std::net::Ipv4Addr>]| -> Vec<(u32, u8)> {
        v.iter()
            .map(|n| {
                let len = n.prefix_len();
                let keep = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                (u32::from(n.prefix().ip()) & keep, len)
            })
            .collect()
    };
    assert_eq!(
        as_pairs(&update.withdrawn),
        e.withdrawn,
        "withdrawn; {}",
        ctx()
    );
    assert_eq!(
        as_pairs(&update.announced),
        e.announced,
        "announced; {}",
        ctx()
    );

    if let Some(m) = malformed {
        let errors_only_discard = !m.session_reset && !m.treat_as_withdraw;
        let reachable = e.classic_nlri
            || update
                .attributes
                .iter()
                .any(|a| match a {
                    PathAttribute::MpReachNlri(r) => !r.prefixes.is_empty(),
                    PathAttribute::MpReachNlriUndecoded(r) => r.has_nlri(),
                    _ => false,
                });
        let raw_mp_reach = e.framed.contains(&MP_REACH);
        let other_than_unreach = e.framed.iter().any(|&t| t != MP_UNREACH);
        let recovery = UpdateRecovery::classify(m.clone());
        if m.session_reset {
            assert!(recovery.is_session_reset(), "§3(h): reset lost; {}", ctx());
        } else if errors_only_discard {
            assert!(
                !recovery.is_session_reset(),
                "§5.2: attribute discard alone must not reset; {}",
                ctx()
            );
        } else if !reachable && !raw_mp_reach && other_than_unreach {
            assert!(
                recovery.is_session_reset(),
                "§5.2: a withdraw error in an UPDATE with attributes and no reachable \
                 NLRI must reset; {}",
                ctx()
            );
        } else if reachable {
            assert!(
                !recovery.is_session_reset(),
                "treat-as-withdraw with reachable NLRI must not reset; {}",
                ctx()
            );
        }
        return;
    }

    // Clean: every value the oracle could state is held as sent.
    for (t, value) in &e.values {
        let held: Option<Vec<u8>> = update.attributes.iter().find_map(|a| match (a, *t) {
            (PathAttribute::Origin(o), ORIGIN) => Some(vec![o.as_u8()]),
            (PathAttribute::NextHop(ip), NEXT_HOP) => Some(ip.octets().to_vec()),
            (PathAttribute::Med(v), MED) | (PathAttribute::LocalPref(v), LOCAL_PREF) => {
                Some(v.to_be_bytes().to_vec())
            }
            (PathAttribute::OriginatorId(ip), ORIGINATOR_ID) => Some(ip.octets().to_vec()),
            (PathAttribute::OnlyToCustomer(asn), OTC) => {
                Some(u32::from(*asn).to_be_bytes().to_vec())
            }
            (PathAttribute::Communities(cs), COMMUNITY) => Some(
                cs.iter()
                    .flat_map(|c| u32::from(*c).to_be_bytes())
                    .collect(),
            ),
            (
                PathAttribute::Unknown {
                    type_code, value, ..
                },
                t,
            ) if *type_code == t => Some(value.clone()),
            _ => None,
        });
        assert_eq!(
            held.as_ref(),
            Some(value),
            "attribute {t} as sent; {}",
            ctx()
        );
    }

    // Clean: the encoding decodes again to the same UPDATE.
    let again = BgpMessage::Update(update.clone()).encode_with(width);
    sent_flags_ok(&again, &ctx);
    match BgpMessage::decode_with_limit_and_caps(&again, MAX_LEN_EXTENDED, width, peer) {
        Ok(BgpMessage::Update(u2)) => {
            assert_eq!(u2.withdrawn, update.withdrawn, "withdrawn; {}", ctx());
            assert_eq!(u2.announced, update.announced, "announced; {}", ctx());
            assert_eq!(by_type(&u2), by_type(&update), "attributes; {}", ctx());
        }
        other => panic!("re-encoded UPDATE decoded as {other:?}; {}", ctx()),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() + HEADER_LEN > MAX_LEN {
        return;
    }
    for width in [AsnWidth::Two, AsnWidth::Four] {
        for peer in [
            PeerType::Internal,
            PeerType::External,
            PeerType::ConfedMember,
        ] {
            check(data, width, peer);
        }
    }
});
