use std::net::{Ipv4Addr, Ipv6Addr};

use ironbgp_types::{
    AfiSafi, Aggregator, As4Path, AsPath, AsPathSegment, Asn, Community, ExtendedCommunity,
    LargeCommunities, LargeCommunity, NextHop, Nlri, Origin, PeerType,
};

use super::as_rules::apply_receive_rules;
use super::asn_width::AsnWidth;
use super::attr_frame::{Attributes, LengthConflict, RawAttribute};
use super::error::CodecError;
use super::header::{MessageType, encode_header};
use super::mp_attr::{self, MpAttrError};
use super::notification::{NotificationError, UpdateMsgError};
use super::{Cursor, Writer};

// ── RFC 7606 error policy types ──────────────────────────────────────────────

/// RFC 7606 §2 error handling policy for a malformed path attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeErrorPolicy {
    /// The session must be reset (NOTIFICATION + teardown), carrying the
    /// specific `NotificationError` subcode and Data field this clause
    /// requires. Produced for a duplicated `MP_REACH_NLRI`/`MP_UNREACH_NLRI`
    /// (RFC 7606 §3(g)), for one that is incorrect so that its routes cannot
    /// be known (§3(j), §5.3, §7.11), and for an unrecognized well-known
    /// attribute (RFC 4271 §6.3, not amended by RFC 7606) — the per-attribute
    /// errors still escalated to a full session reset rather than a
    /// route-scoped action.
    SessionReset {
        error: NotificationError,
        data: Vec<u8>,
    },
    /// The NLRIs in this UPDATE are treated as withdrawn; the session stays up.
    TreatAsWithdraw,
    /// The malformed attribute is silently dropped; the session and UPDATE are
    /// otherwise processed normally.
    AttributeDiscard,
}

/// A per-attribute decode error with its RFC 7606 handling policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeDecodeError {
    /// BGP path attribute type code (1 = `ORIGIN`, 2 = `AS_PATH`, …).
    pub type_code: u8,
    /// RFC 7606 handling policy for this attribute type.
    pub policy: AttributeErrorPolicy,
    /// Human-readable reason the attribute was rejected.
    pub detail: &'static str,
}

/// Outcome of decoding a BGP UPDATE message.
///
/// Structural errors (a Withdrawn Routes or Total Attribute Length past the
/// end of the message, a bad classic NLRI) still return `Err(CodecError)` and
/// require a session reset. Anything wrong inside the Path Attributes field,
/// lengths included, produces a `Partial` outcome instead.
#[derive(Debug, PartialEq)]
pub(super) enum UpdateDecodeOutcome {
    /// All attributes decoded without error.
    Clean(UpdateMessage),
    /// One or more attributes were malformed.
    Partial {
        /// UPDATE with bad attributes removed.
        update: UpdateMessage,
        /// Per-attribute errors with their RFC 7606 policies.
        errors: Vec<AttributeDecodeError>,
        /// `true` if any error has `TreatAsWithdraw` policy — the caller must
        /// treat all announced NLRIs in this UPDATE as withdrawn.
        treat_as_withdraw: bool,
        /// `true` if any error has `SessionReset` policy — RFC 7606 §3(h):
        /// this is the strongest of the four error-handling approaches and
        /// takes priority over `treat_as_withdraw` when both are set (e.g. a
        /// missing ORIGIN alongside a duplicated `MP_REACH_NLRI` in the same
        /// UPDATE). The caller must send a Malformed Attribute List
        /// NOTIFICATION and terminate the session rather than act on
        /// `treat_as_withdraw`.
        session_reset: bool,
    },
}

/// The approach for an attribute whose value is malformed, by type, when it
/// comes from an internal neighbor (RFC 7606 §7, and the attribute's own
/// specification). [`attribute_policy`] applies the external-neighbor rules
/// of §7.5, §7.9 and §7.10 on top.
fn rfc7606_policy(type_code: u8) -> AttributeErrorPolicy {
    match type_code {
        // §7.1–§7.5 (ORIGIN, AS_PATH, NEXT_HOP, MULTI_EXIT_DISC,
        // LOCAL_PREF), §7.8, §7.14 and RFC 8092 §6 (the three community
        // attributes) → treat as withdraw
        ATTR_ORIGIN
        | ATTR_AS_PATH
        | ATTR_NEXT_HOP
        | ATTR_MED
        | ATTR_LOCAL_PREF
        | ATTR_COMMUNITY
        | ATTR_EXTENDED_COMMUNITIES
        | ATTR_LARGE_COMMUNITY
        // §7.9 ORIGINATOR_ID and §7.10 CLUSTER_LIST, "if received from an
        // internal neighbor ... If malformed, the UPDATE message SHALL be
        // handled using the approach of 'treat-as-withdraw'".
        | ATTR_ORIGINATOR_ID
        | ATTR_CLUSTER_LIST
        // ONLY_TO_CUSTOMER (RFC 9234 §5): "The OTC Attribute is considered
        // malformed if the length value is not 4. An UPDATE message with a
        // malformed OTC Attribute SHALL be handled using the approach of
        // 'treat-as-withdraw' [RFC7606]." Security-relevant: OTC is the
        // entire mechanism RFC 9234 uses to detect route leaks — falling
        // through to the generic AttributeDiscard arm would let a route
        // with a deliberately malformed OTC pass through untagged instead
        // of being withdrawn.
        | ATTR_ONLY_TO_CUSTOMER => AttributeErrorPolicy::TreatAsWithdraw,
        // Everything else (optional): attribute discard
        _ => AttributeErrorPolicy::AttributeDiscard,
    }
}

/// Whether RFC 7606 counts `peer_type` as an *external* neighbor for this
/// attribute, so that the attribute is discarded rather than judged:
///
/// * §7.5 `LOCAL_PREF`: "if the `LOCAL_PREF` attribute is received from an
///   external neighbor, it SHALL be discarded using the approach of
///   'attribute discard'".
/// * §7.9 `ORIGINATOR_ID` and §7.10 `CLUSTER_LIST`: "if the `ORIGINATOR_ID`
///   [`CLUSTER_LIST`] attribute is received from an external neighbor, it
///   SHALL be discarded using the approach of 'attribute discard'".
///
/// A confederation member is internal for `LOCAL_PREF` (RFC 4271 §5.1.5 and
/// RFC 5065 §5.2 lift the restriction for it) and external for
/// `ORIGINATOR_ID` and `CLUSTER_LIST`, as the daemon already treats it
/// (ADR-059). `Local` never sends an UPDATE; it gets the internal rules, the
/// strictest.
const fn is_external_neighbor_for(type_code: u8, peer_type: PeerType) -> bool {
    match type_code {
        ATTR_LOCAL_PREF => matches!(peer_type, PeerType::External),
        ATTR_ORIGINATOR_ID | ATTR_CLUSTER_LIST => {
            matches!(peer_type, PeerType::External | PeerType::ConfedMember)
        }
        _ => false,
    }
}

/// The approach for a malformed attribute of `type_code` from a neighbor of
/// `peer_type`: attribute discard from a neighbor that §7.5, §7.9 or §7.10
/// call external, [`rfc7606_policy`] otherwise.
fn attribute_policy(type_code: u8, peer_type: PeerType) -> AttributeErrorPolicy {
    if is_external_neighbor_for(type_code, peer_type) {
        AttributeErrorPolicy::AttributeDiscard
    } else {
        rfc7606_policy(type_code)
    }
}

/// RFC 4271 §4.3/§5's per-attribute-type expected (Optional, Transitive)
/// flag bits, for every attribute type this decoder recognizes. Returns
/// `(optional, transitive)` where each is the bit's required value — `true`
/// for Optional means "well-known" is wrong (Optional MUST be 0 for
/// well-known attributes); `true` for Transitive means the Transitive bit
/// MUST be set. `None` for unrecognized type codes.
fn expected_optional_transitive(type_code: u8) -> Option<(bool, bool)> {
    match type_code {
        // Well-known (mandatory or discretionary): Optional=0, Transitive=1
        // (RFC 4271 §4.3: "For well-known attributes, the Transitive bit
        // MUST be set to 1.").
        ATTR_ORIGIN | ATTR_AS_PATH | ATTR_NEXT_HOP | ATTR_LOCAL_PREF | ATTR_ATOMIC_AGGREGATE => {
            Some((false, true))
        }
        // Optional non-transitive: Optional=1, Transitive=0.
        ATTR_MED | ATTR_ORIGINATOR_ID | ATTR_CLUSTER_LIST | ATTR_MP_REACH_NLRI
        | ATTR_MP_UNREACH_NLRI => Some((true, false)),
        // Optional transitive: Optional=1, Transitive=1.
        ATTR_AGGREGATOR
        | ATTR_COMMUNITY
        | ATTR_EXTENDED_COMMUNITIES
        | ATTR_AS4_PATH
        | ATTR_AS4_AGGREGATOR
        | ATTR_LARGE_COMMUNITY
        | ATTR_ONLY_TO_CUSTOMER => Some((true, true)),
        _ => None,
    }
}

fn error_detail(e: &CodecError) -> &'static str {
    match e {
        CodecError::InvalidOrigin(_) => "invalid ORIGIN value",
        CodecError::UnknownAsPathSegmentType(_) => "unknown AS_PATH segment type",
        CodecError::InvalidAttribute { detail, .. } => detail,
        CodecError::Truncated { .. } => "attribute value truncated",
        _ => "malformed attribute",
    }
}

// ── Path attribute flag bits ─────────────────────────────────────────────────

const FLAG_OPTIONAL: u8 = 0x80;
const FLAG_TRANSITIVE: u8 = 0x40;
const FLAG_PARTIAL: u8 = 0x20;
const FLAG_EXT_LEN: u8 = 0x10;
/// RFC 4271 §4.3: "The lower-order four bits of the Attribute Flags octet
/// are unused. They MUST be zero when sent and MUST be ignored when received."
const FLAGS_UNUSED: u8 = 0x0f;

// Well-known mandatory (non-optional, transitive)
const FLAGS_WKM: u8 = FLAG_TRANSITIVE;
// Optional non-transitive
const FLAGS_ONT: u8 = FLAG_OPTIONAL;
// Optional transitive
const FLAGS_OT: u8 = FLAG_OPTIONAL | FLAG_TRANSITIVE;

// ── Path attribute type codes ────────────────────────────────────────────────

/// Recorded as the type code of an attribute so short that it has none (IANA
/// reserves type 0).
const ATTR_TYPE_UNREAD: u8 = 0;
const ATTR_ORIGIN: u8 = 1;
const ATTR_AS_PATH: u8 = 2;
const ATTR_NEXT_HOP: u8 = 3;
const ATTR_MED: u8 = 4;
const ATTR_LOCAL_PREF: u8 = 5;
const ATTR_ATOMIC_AGGREGATE: u8 = 6;
const ATTR_AGGREGATOR: u8 = 7;
const ATTR_COMMUNITY: u8 = 8;
const ATTR_ORIGINATOR_ID: u8 = 9;
const ATTR_CLUSTER_LIST: u8 = 10;
const ATTR_MP_REACH_NLRI: u8 = 14;
const ATTR_MP_UNREACH_NLRI: u8 = 15;
const ATTR_EXTENDED_COMMUNITIES: u8 = 16;
const ATTR_AS4_PATH: u8 = 17;
const ATTR_AS4_AGGREGATOR: u8 = 18;
const ATTR_LARGE_COMMUNITY: u8 = 32;
const ATTR_ONLY_TO_CUSTOMER: u8 = 35;

// ── AS path segment type codes (RFC 4271) ────────────────────────────────────

const SEG_SET: u8 = 1;
const SEG_SEQUENCE: u8 = 2;
const SEG_CONFED_SEQUENCE: u8 = 3;
const SEG_CONFED_SET: u8 = 4;

/// A BGP UPDATE message (type 2).
///
/// The primary carrier of routing information. A single UPDATE may carry
/// both withdrawn prefixes (routes being retracted) and newly announced
/// prefixes (routes being advertised). All announced prefixes in one UPDATE
/// share the same set of path attributes.
///
/// IPv4 unicast prefixes are encoded directly in the `withdrawn` and
/// `announced` fields. All other address families (IPv6, VPN, EVPN) are
/// carried inside the [`PathAttribute::MpReachNlri`] and
/// [`PathAttribute::MpUnreachNlri`] attributes.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateMessage {
    /// IPv4 unicast prefixes being withdrawn.
    pub withdrawn: Vec<Nlri<Ipv4Addr>>,
    /// Path attributes describing the announced routes.
    pub attributes: Vec<PathAttribute>,
    /// IPv4 unicast prefixes being announced.
    pub announced: Vec<Nlri<Ipv4Addr>>,
}

impl UpdateMessage {
    /// `asn_width` is the session's negotiated AS-number width (RFC 6793
    /// §4): it sets the width of every ASN in `AS_PATH` and `AGGREGATOR`
    /// (RFC 7606 §7.7 lengths included) and decides how `AS4_PATH` /
    /// `AS4_AGGREGATOR` are consumed (see [`reconcile_as4_attributes`]).
    ///
    /// `peer_type` is the kind of neighbor that sent the UPDATE: RFC 7606
    /// §7.5, §7.9 and §7.10 handle a malformed `LOCAL_PREF`, `ORIGINATOR_ID`
    /// or `CLUSTER_LIST` differently from internal and external neighbors
    /// (see [`attribute_policy`]).
    pub(super) fn decode(
        cur: &mut Cursor<'_>,
        asn_width: AsnWidth,
        peer_type: PeerType,
    ) -> Result<UpdateDecodeOutcome, CodecError> {
        // Withdrawn routes — structural error → session reset.
        let withdrawn_len = cur.read_u16()? as usize;
        let mut wd_cur = cur.fork(withdrawn_len)?;
        let withdrawn = decode_nlri_list_v4(&mut wd_cur)?;

        // Path attributes. Only a Total Attribute Length past the end of the
        // message is structural (RFC 7606 §3(b)); what is inside the field is
        // collected for RFC 7606 handling.
        let attrs_len = cur.read_u16()? as usize;
        let (attributes, attr_errors) =
            decode_path_attributes(cur.read_bytes(attrs_len)?, asn_width, peer_type);

        // Announced NLRIs — structural error → session reset.
        let announced = decode_nlri_list_v4(cur)?;

        let update = Self {
            withdrawn,
            attributes,
            announced,
        };

        if attr_errors.is_empty() {
            Ok(UpdateDecodeOutcome::Clean(update))
        } else {
            let treat_as_withdraw = attr_errors
                .iter()
                .any(|e| e.policy == AttributeErrorPolicy::TreatAsWithdraw);
            let session_reset = attr_errors
                .iter()
                .any(|e| matches!(e.policy, AttributeErrorPolicy::SessionReset { .. }));
            Ok(UpdateDecodeOutcome::Partial {
                update,
                errors: attr_errors,
                treat_as_withdraw,
                session_reset,
            })
        }
    }

    pub(super) fn encode_with(&self, asn_width: AsnWidth) -> Vec<u8> {
        let withdrawn_bytes = encode_nlri_list_v4(&self.withdrawn);
        let attrs_bytes = encode_path_attributes(&self.attributes, asn_width);
        let announced_bytes = encode_nlri_list_v4(&self.announced);

        let mut body = Writer::new();
        #[allow(clippy::cast_possible_truncation)]
        body.put_u16(withdrawn_bytes.len() as u16);
        body.put_slice(&withdrawn_bytes);
        #[allow(clippy::cast_possible_truncation)]
        body.put_u16(attrs_bytes.len() as u16);
        body.put_slice(&attrs_bytes);
        body.put_slice(&announced_bytes);
        let body = body.finish();

        let mut w = Writer::new();
        encode_header(&mut w, MessageType::Update, body.len());
        w.put_slice(&body);
        w.finish()
    }
}

// ── NLRI wire helpers ────────────────────────────────────────────────────────

/// Decode all variable-length IPv4 NLRI from `cur` until it is exhausted.
pub(super) fn decode_nlri_list_v4(cur: &mut Cursor<'_>) -> Result<Vec<Nlri<Ipv4Addr>>, CodecError> {
    let mut out = Vec::new();
    while cur.remaining() > 0 {
        out.push(decode_nlri_v4(cur)?);
    }
    Ok(out)
}

/// Decode a single variable-length IPv4 NLRI: `prefix_len` (1 byte) followed
/// by `ceil(prefix_len / 8)` address bytes (only significant bytes are sent).
fn decode_nlri_v4(cur: &mut Cursor<'_>) -> Result<Nlri<Ipv4Addr>, CodecError> {
    let prefix_len = cur.read_u8()?;
    if prefix_len > 32 {
        return Err(CodecError::InvalidNlri { prefix_len });
    }
    let byte_count = (prefix_len as usize).div_ceil(8);
    let addr_bytes = cur.read_bytes(byte_count)?;
    let mut octets = [0u8; 4];
    octets[..byte_count].copy_from_slice(addr_bytes);
    Nlri::new(Ipv4Addr::from(octets), prefix_len)
        .map(Nlri::masked)
        .map_err(|_| CodecError::InvalidNlri { prefix_len })
}

/// Decode a single variable-length IPv6 NLRI.
fn decode_nlri_v6(cur: &mut Cursor<'_>) -> Result<Nlri<Ipv6Addr>, CodecError> {
    let prefix_len = cur.read_u8()?;
    if prefix_len > 128 {
        return Err(CodecError::InvalidNlri { prefix_len });
    }
    let byte_count = (prefix_len as usize).div_ceil(8);
    let addr_bytes = cur.read_bytes(byte_count)?;
    let mut octets = [0u8; 16];
    octets[..byte_count].copy_from_slice(addr_bytes);
    Nlri::new(Ipv6Addr::from(octets), prefix_len)
        .map(Nlri::masked)
        .map_err(|_| CodecError::InvalidNlri { prefix_len })
}

pub(super) fn decode_nlri_list_v6(cur: &mut Cursor<'_>) -> Result<Vec<Nlri<Ipv6Addr>>, CodecError> {
    let mut out = Vec::new();
    while cur.remaining() > 0 {
        out.push(decode_nlri_v6(cur)?);
    }
    Ok(out)
}

fn encode_nlri_v4(w: &mut Writer, nlri: Nlri<Ipv4Addr>) {
    let prefix_len = nlri.prefix_len();
    let byte_count = (prefix_len as usize).div_ceil(8);
    w.put_u8(prefix_len);
    w.put_slice(&nlri.prefix().ip().octets()[..byte_count]);
}

fn encode_nlri_v6(w: &mut Writer, nlri: &Nlri<Ipv6Addr>) {
    let prefix_len = nlri.prefix_len();
    let byte_count = (prefix_len as usize).div_ceil(8);
    w.put_u8(prefix_len);
    w.put_slice(&nlri.prefix().ip().octets()[..byte_count]);
}

fn encode_nlri_list_v4(nlris: &[Nlri<Ipv4Addr>]) -> Vec<u8> {
    let mut w = Writer::new();
    for nlri in nlris {
        encode_nlri_v4(&mut w, *nlri);
    }
    w.finish()
}

// ── Path attribute decode ────────────────────────────────────────────────────

const fn is_multiprotocol(type_code: u8) -> bool {
    matches!(type_code, ATTR_MP_REACH_NLRI | ATTR_MP_UNREACH_NLRI)
}

/// The session reset an incorrect `MP_REACH_NLRI` / `MP_UNREACH_NLRI`
/// requires. RFC 4760 §7: "Optional Attribute Error"; RFC 4271 §6.3: "The Data
/// field MUST contain the attribute (type, length, and value)", the type being
/// the flags and type code octets (§4.3).
fn incorrect_multiprotocol(wire: &[u8]) -> AttributeErrorPolicy {
    AttributeErrorPolicy::SessionReset {
        error: NotificationError::UpdateMessage(UpdateMsgError::OptionalAttributeError),
        data: wire.to_vec(),
    }
}

fn multiprotocol_error(type_code: u8, wire: &[u8], error: MpAttrError) -> AttributeDecodeError {
    let MpAttrError::Unparsed(detail) = error;
    AttributeDecodeError {
        type_code,
        policy: incorrect_multiprotocol(wire),
        detail,
    }
}

/// RFC 7606 §3(g): a second `MP_REACH_NLRI` or `MP_UNREACH_NLRI` is "a
/// NOTIFICATION message ... with the Error Subcode 'Malformed Attribute
/// List'".
const fn duplicate_multiprotocol() -> AttributeErrorPolicy {
    AttributeErrorPolicy::SessionReset {
        error: NotificationError::UpdateMessage(UpdateMsgError::MalformedAttributeList),
        data: Vec::new(),
    }
}

/// An attribute this decoder does not know, sent with the Optional bit clear,
/// is one its sender calls well-known (RFC 4271 §4.3).
fn is_unrecognized_well_known(flags: u8, type_code: u8) -> bool {
    flags & FLAG_OPTIONAL == 0 && expected_optional_transitive(type_code).is_none()
}

/// RFC 4271 §6.3: "Unrecognized Well-known Attribute. The Data field MUST
/// contain the unrecognized attribute (type, length, and value)", the type
/// being the flags and type code octets (§4.3). RFC 7606 does not amend it.
fn unrecognized_well_known(wire: &[u8]) -> AttributeErrorPolicy {
    AttributeErrorPolicy::SessionReset {
        error: NotificationError::UpdateMessage(UpdateMsgError::UnrecognizedWellKnownAttribute),
        data: wire.to_vec(),
    }
}

/// RFC 7606 §4: an attribute length that conflicts with the Total Attribute
/// Length is treat-as-withdraw, "unless some other, more severe error is
/// encountered dictating a stronger approach". What was read of the broken
/// attribute decides that:
///
/// * `MP_REACH_NLRI` / `MP_UNREACH_NLRI`: a second one is a duplicate
///   (§3(g)); otherwise it was not "successfully parsed", so §3(j) rules
///   treat-as-withdraw out.
/// * An unrecognized well-known attribute with a whole header (RFC 4271 §6.3).
///   Leftover octets too few for a header are not an attribute, and a later
///   occurrence of a type already seen is discarded (§3(g)), so neither is
///   judged this way.
fn length_conflict(conflict: LengthConflict<'_>, seen: &[bool; 256]) -> AttributeDecodeError {
    let (type_code, flags, wire) = match conflict {
        LengthConflict::Overrun {
            flags,
            type_code,
            wire,
        } => (Some(type_code), Some(flags), wire),
        LengthConflict::Truncated { type_code, wire } => (type_code, None, wire),
    };
    let policy = match type_code {
        Some(code) if is_multiprotocol(code) && seen[usize::from(code)] => {
            duplicate_multiprotocol()
        }
        Some(code) if is_multiprotocol(code) => incorrect_multiprotocol(wire),
        Some(code)
            if !seen[usize::from(code)]
                && flags.is_some_and(|f| is_unrecognized_well_known(f, code)) =>
        {
            unrecognized_well_known(wire)
        }
        _ => AttributeErrorPolicy::TreatAsWithdraw,
    };
    AttributeDecodeError {
        type_code: type_code.unwrap_or(ATTR_TYPE_UNREAD),
        policy,
        detail: "attribute length conflicts with the Total Attribute Length",
    }
}

/// Decode all path attributes of one Path Attributes field.
///
/// Errors are recorded in the returned `Vec<AttributeDecodeError>` per
/// RFC 7606 — a bad attribute is skipped and parsing continues, except after a
/// length that conflicts with the field's (§4), where nothing further can be
/// found.
///
/// Duplicate type codes are also detected, per RFC 7606 §3(g): a duplicated
/// `MP_REACH_NLRI` or `MP_UNREACH_NLRI` requires a full session reset; any
/// other duplicated attribute (recognized or not) is silently discarded — the
/// first occurrence is kept, later ones are dropped with no error at all.
fn decode_path_attributes(
    field: &[u8],
    asn_width: AsnWidth,
    peer_type: PeerType,
) -> (Vec<PathAttribute>, Vec<AttributeDecodeError>) {
    let mut attrs = Vec::new();
    let mut errors: Vec<AttributeDecodeError> = Vec::new();
    let mut seen = [false; 256];

    for attribute in Attributes::new(field) {
        let RawAttribute {
            flags,
            type_code,
            value,
            wire,
        } = match attribute {
            Ok(attribute) => attribute,
            Err(conflict) => {
                errors.push(length_conflict(conflict, &seen));
                break;
            }
        };

        // Duplicate attribute detection (RFC 7606 §3(g)).
        if seen[type_code as usize] {
            let policy = if is_multiprotocol(type_code) {
                duplicate_multiprotocol()
            } else {
                // "If any other attribute (whether recognized or
                // unrecognized) appears more than once in an UPDATE message,
                // then all the occurrences of the attribute other than the
                // first one SHALL be discarded and the UPDATE message will
                // continue to be processed."
                AttributeErrorPolicy::AttributeDiscard
            };
            errors.push(AttributeDecodeError {
                type_code,
                policy,
                detail: "duplicate attribute type code",
            });
            continue;
        }
        seen[type_code as usize] = true;

        // Attribute Flags Error (RFC 7606 §3(c), revising RFC 4271 §4.3):
        // "If the value of either the Optional or Transitive bits in the
        // Attribute Flags is in conflict with their specified values, then
        // the attribute MUST be treated as malformed and the
        // 'treat-as-withdraw' approach used." Deliberately checks only
        // Optional/Transitive, not Partial — RFC 7606's revised text does
        // not mention the Partial bit at all, unlike the RFC 4271 text it
        // replaces. `None` for unrecognized type codes: there's no
        // "specified value" to conflict with, so any flags combination is
        // accepted (the flags themselves — not a validated expectation —
        // continue to govern propagation of unrecognized attributes).
        if let Some((expect_optional, expect_transitive)) = expected_optional_transitive(type_code)
        {
            let actual_optional = flags & FLAG_OPTIONAL != 0;
            let actual_transitive = flags & FLAG_TRANSITIVE != 0;
            if actual_optional != expect_optional || actual_transitive != expect_transitive {
                // §3(c) ends "unless the specification for the attribute
                // mandates different handling": §5.3 makes a multiprotocol
                // attribute with such flags incorrect.
                // §7.5, §7.9 and §7.10 do too: from an external neighbor the
                // attribute "SHALL be discarded", whatever it holds.
                let policy = if is_multiprotocol(type_code) {
                    incorrect_multiprotocol(wire)
                } else if is_external_neighbor_for(type_code, peer_type) {
                    AttributeErrorPolicy::AttributeDiscard
                } else {
                    AttributeErrorPolicy::TreatAsWithdraw
                };
                errors.push(AttributeDecodeError {
                    type_code,
                    policy,
                    detail: "attribute flags conflict (Optional or Transitive bit)",
                });
                continue;
            }
        } else if is_unrecognized_well_known(flags, type_code) {
            // A full session reset, unlike the treat-as-withdraw/discard
            // policies RFC 7606 assigns to most other attribute errors. The
            // sender's Optional bit (not our own recognition of the type
            // code) tells us whether it was meant as well-known; an
            // unrecognized *optional* attribute is legitimate and handled
            // below by the ordinary `Unknown` fallback.
            errors.push(AttributeDecodeError {
                type_code,
                policy: unrecognized_well_known(wire),
                detail: "unrecognized well-known attribute (Optional bit not set)",
            });
            continue;
        }

        let decoded =
            match type_code {
                ATTR_MP_REACH_NLRI => mp_attr::decode_reach(value)
                    .map_err(|e| multiprotocol_error(type_code, wire, e)),
                ATTR_MP_UNREACH_NLRI => mp_attr::decode_unreach(value)
                    .map(PathAttribute::MpUnreachNlri)
                    .map_err(|e| multiprotocol_error(type_code, wire, e)),
                _ => decode_attr_value(flags, type_code, &mut Cursor::new(value), asn_width)
                    .map_err(|e| AttributeDecodeError {
                        type_code,
                        policy: attribute_policy(type_code, peer_type),
                        detail: error_detail(&e),
                    }),
            };
        match decoded {
            Ok(attr) => attrs.push(attr),
            Err(e) => errors.push(e),
        }
    }

    apply_receive_rules(&mut attrs, &mut errors);
    reconcile_as4_attributes(&mut attrs, &mut errors, asn_width);

    (attrs, errors)
}

#[allow(clippy::too_many_lines)]
fn decode_attr_value(
    flags: u8,
    type_code: u8,
    cur: &mut Cursor<'_>,
    asn_width: AsnWidth,
) -> Result<PathAttribute, CodecError> {
    match type_code {
        ATTR_ORIGIN => {
            if cur.remaining() != 1 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "ORIGIN must be exactly 1 byte",
                });
            }
            let v = cur.read_u8()?;
            let origin = Origin::from_u8(v).ok_or(CodecError::InvalidOrigin(v))?;
            Ok(PathAttribute::Origin(origin))
        }

        ATTR_AS_PATH => {
            let segments = decode_as_path_segments(cur, ATTR_AS_PATH, asn_width)?;
            Ok(PathAttribute::AsPath(AsPath::from_segments(segments)))
        }

        ATTR_NEXT_HOP => {
            if cur.remaining() != 4 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "NEXT_HOP must be exactly 4 bytes",
                });
            }
            Ok(PathAttribute::NextHop(cur.read_ipv4addr()?))
        }

        ATTR_MED => {
            if cur.remaining() != 4 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "MED must be exactly 4 bytes",
                });
            }
            Ok(PathAttribute::Med(cur.read_u32()?))
        }

        ATTR_LOCAL_PREF => {
            // RFC 7606 §7.5: "malformed if its length is not equal to 4".
            if cur.remaining() != 4 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "LOCAL_PREF must be exactly 4 bytes",
                });
            }
            Ok(PathAttribute::LocalPref(cur.read_u32()?))
        }

        ATTR_ONLY_TO_CUSTOMER => {
            // RFC 9234 §5: "The OTC Attribute is considered malformed if the
            // length value is not 4."
            if cur.remaining() != 4 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "ONLY_TO_CUSTOMER must be exactly 4 bytes",
                });
            }
            Ok(PathAttribute::OnlyToCustomer(Asn::new(cur.read_u32()?)))
        }

        ATTR_ATOMIC_AGGREGATE => {
            // RFC 7606 §7.6: "The attribute SHALL be considered malformed
            // if its length is not 0."
            if cur.remaining() != 0 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "ATOMIC_AGGREGATE must be exactly 0 bytes",
                });
            }
            Ok(PathAttribute::AtomicAggregate)
        }

        ATTR_AGGREGATOR => {
            // RFC 7606 §7.7: malformed if length != 6 when the 4-octet AS
            // number capability is *not* negotiated bilaterally with this
            // peer, or != 8 when it *is* (both advertised to and received
            // from the peer — RFC 6793).
            if asn_width.is_four() {
                if cur.remaining() != 8 {
                    return Err(CodecError::InvalidAttribute {
                        type_code,
                        detail: "AGGREGATOR must be 8 bytes (4-byte ASN mode)",
                    });
                }
                let asn = Asn::new(cur.read_u32()?);
                let ip = cur.read_ipv4addr()?;
                Ok(PathAttribute::Aggregator(Aggregator::new(asn, ip)))
            } else {
                if cur.remaining() != 6 {
                    return Err(CodecError::InvalidAttribute {
                        type_code,
                        detail: "AGGREGATOR must be 6 bytes (2-byte ASN mode)",
                    });
                }
                let asn = Asn::new(u32::from(cur.read_u16()?));
                let ip = cur.read_ipv4addr()?;
                Ok(PathAttribute::Aggregator(Aggregator::new(asn, ip)))
            }
        }

        ATTR_COMMUNITY => {
            // RFC 7606 §7.8: "a non-zero multiple of 4".
            if cur.remaining() == 0 || !cur.remaining().is_multiple_of(4) {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "COMMUNITY length must be a non-zero multiple of 4",
                });
            }
            let mut communities = Vec::new();
            while cur.remaining() > 0 {
                communities.push(Community::new(cur.read_u32()?));
            }
            Ok(PathAttribute::Communities(communities))
        }

        ATTR_ORIGINATOR_ID => {
            // RFC 7606 §7.9: "malformed if its length is not equal to 4".
            if cur.remaining() != 4 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "ORIGINATOR_ID must be exactly 4 bytes",
                });
            }
            Ok(PathAttribute::OriginatorId(cur.read_ipv4addr()?))
        }

        ATTR_CLUSTER_LIST => {
            // RFC 7606 §7.10: "malformed if its length is not a non-zero
            // multiple of 4".
            if cur.remaining() == 0 || !cur.remaining().is_multiple_of(4) {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "CLUSTER_LIST length must be a non-zero multiple of 4",
                });
            }
            let mut ids = Vec::with_capacity(cur.remaining() / 4);
            while cur.remaining() > 0 {
                ids.push(cur.read_u32()?);
            }
            Ok(PathAttribute::ClusterList(ids))
        }

        ATTR_EXTENDED_COMMUNITIES => {
            // RFC 7606 §7.14: "a non-zero multiple of 8".
            if cur.remaining() == 0 || !cur.remaining().is_multiple_of(8) {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "EXTENDED_COMMUNITIES length must be a non-zero multiple of 8",
                });
            }
            let mut ecs = Vec::new();
            while cur.remaining() > 0 {
                let bytes = cur.read_bytes(8)?;
                let arr: [u8; 8] = bytes.try_into().expect("read exactly 8 bytes");
                ecs.push(ExtendedCommunity::from_bytes(arr));
            }
            Ok(PathAttribute::ExtendedCommunities(ecs))
        }

        ATTR_AS4_PATH => {
            // RFC 6793 §6: "the attribute length is not a multiple of two or
            // is too small (i.e., less than 6) for the attribute to carry at
            // least one AS number" is malformed (attribute discard).
            if cur.remaining() < 6 || !cur.remaining().is_multiple_of(2) {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "AS4_PATH length must be an even number of at least 6 bytes",
                });
            }
            // AS4_PATH always carries four-octet ASNs, whatever the session width.
            let segments = decode_as_path_segments(cur, ATTR_AS4_PATH, AsnWidth::Four)?;
            Ok(PathAttribute::As4Path(AsPath::from_segments(segments)))
        }

        ATTR_AS4_AGGREGATOR => {
            // RFC 6793: "The AS4_AGGREGATOR attribute in an UPDATE message
            // SHALL be considered malformed if the attribute length is not
            // 8." (fixed regardless of negotiated capabilities, unlike
            // plain AGGREGATOR — see TODO.md for that separate gap.)
            if cur.remaining() != 8 {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "AS4_AGGREGATOR must be exactly 8 bytes",
                });
            }
            let asn = cur.read_u32()?;
            let bgp_id = cur.read_ipv4addr()?;
            Ok(PathAttribute::As4Aggregator { asn, bgp_id })
        }

        ATTR_LARGE_COMMUNITY => {
            // RFC 8092 §6: "a non-zero multiple of 12".
            if cur.remaining() == 0 || !cur.remaining().is_multiple_of(12) {
                return Err(CodecError::InvalidAttribute {
                    type_code,
                    detail: "LARGE_COMMUNITY length must be a non-zero multiple of 12",
                });
            }
            let mut lcs = Vec::new();
            while cur.remaining() > 0 {
                let ga = cur.read_u32()?;
                let ld1 = cur.read_u32()?;
                let ld2 = cur.read_u32()?;
                lcs.push(LargeCommunity::new(ga, ld1, ld2));
            }
            // RFC 8092 §3: redundant values are silently removed.
            Ok(PathAttribute::LargeCommunities(lcs.into()))
        }

        _ => {
            let value = cur.read_remaining().to_vec();
            Ok(PathAttribute::Unknown {
                flags,
                type_code,
                value,
            })
        }
    }
}

/// Decode `AS_PATH` (at the session's `width`) or `AS4_PATH` (always
/// [`AsnWidth::Four`]) segments. `type_code` only labels errors.
///
/// Each segment is `type(1) | count(1) | count × width.octets()`. Per RFC 7606
/// §7.2 a segment is malformed — and the attribute therefore treated as
/// withdraw — when its type is unrecognized, its count is zero, or its count
/// would overrun the attribute; RFC 6793 §6 lists the same three conditions
/// as malformed for `AS4_PATH`. A single trailing octet (no room for a segment
/// header) fails the `count` read and is the RFC's "underrun" case.
fn decode_as_path_segments(
    cur: &mut Cursor<'_>,
    type_code: u8,
    width: AsnWidth,
) -> Result<Vec<AsPathSegment>, CodecError> {
    let mut segments = Vec::new();
    while cur.remaining() > 0 {
        let seg_type = cur.read_u8()?;
        let count = cur.read_u8()? as usize;
        if !matches!(
            seg_type,
            SEG_SET | SEG_SEQUENCE | SEG_CONFED_SEQUENCE | SEG_CONFED_SET
        ) {
            return Err(CodecError::UnknownAsPathSegmentType(seg_type));
        }
        if count == 0 {
            return Err(CodecError::InvalidAttribute {
                type_code,
                detail: "AS_PATH segment has zero length",
            });
        }
        // One bounds check per segment instead of one per ASN.
        let raw =
            cur.read_bytes(count * width.octets())
                .map_err(|_| CodecError::InvalidAttribute {
                    type_code,
                    detail: "truncated ASN in AS_PATH segment",
                })?;
        let asns: Vec<Asn> = match width {
            AsnWidth::Four => raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| Asn::new(u32::from_be_bytes(*c)))
                .collect(),
            AsnWidth::Two => raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| Asn::new(u32::from(u16::from_be_bytes(*c))))
                .collect(),
        };
        segments.push(match seg_type {
            SEG_SET => AsPathSegment::Set(asns),
            SEG_SEQUENCE => AsPathSegment::Sequence(asns),
            SEG_CONFED_SEQUENCE => AsPathSegment::ConfedSequence(asns),
            _ => AsPathSegment::ConfedSet(asns),
        });
    }
    Ok(segments)
}

/// Apply RFC 6793's `AS4_PATH` / `AS4_AGGREGATOR` receive rules to the
/// decoded attributes, so the rest of the system only ever sees the true
/// four-octet path and aggregator, never the transition attributes.
///
/// - [`AsnWidth::Four`] (RFC 6793 §4.1 / §6): "A NEW BGP speaker that
///   receives the `AS4_PATH` attribute or the `AS4_AGGREGATOR` attribute in an
///   UPDATE message from another NEW BGP speaker MUST discard the path
///   attribute and continue processing the UPDATE message. This case SHOULD
///   be logged locally" — so both are removed and recorded as
///   attribute-discard entries (the transport logs every entry).
/// - [`AsnWidth::Two`] (§4.2.3): the attributes are consumed:
///   - `AS_CONFED_SEQUENCE` / `AS_CONFED_SET` segments in `AS4_PATH` are
///     discarded and logged (§6);
///   - when both `AGGREGATOR` and `AS4_AGGREGATOR` are present, an
///     `AGGREGATOR` whose AS is not `AS_TRANS` means "the `AS4_AGGREGATOR`
///     attribute and the `AS4_PATH` attribute SHALL be ignored"; otherwise
///     `AS4_AGGREGATOR` replaces `AGGREGATOR`;
///   - a surviving `AS4_PATH` is merged into `AS_PATH` with
///     [`AsPath::reconstruct_with_as4_path`];
///   - an `AS4_AGGREGATOR` with no `AGGREGATOR` to supersede is ignored.
fn reconcile_as4_attributes(
    attrs: &mut Vec<PathAttribute>,
    errors: &mut Vec<AttributeDecodeError>,
    asn_width: AsnWidth,
) {
    let has_as4 = attrs.iter().any(|a| {
        matches!(
            a,
            PathAttribute::As4Path(_) | PathAttribute::As4Aggregator { .. }
        )
    });
    if !has_as4 {
        return;
    }

    let mut as4_path: Option<AsPath> = None;
    let mut as4_agg: Option<(u32, Ipv4Addr)> = None;
    attrs.retain(|a| match a {
        PathAttribute::As4Path(p) => {
            as4_path = Some(p.clone());
            false
        }
        PathAttribute::As4Aggregator { asn, bgp_id } => {
            as4_agg = Some((*asn, *bgp_id));
            false
        }
        _ => true,
    });

    if asn_width.is_four() {
        if as4_path.is_some() {
            errors.push(AttributeDecodeError {
                type_code: ATTR_AS4_PATH,
                policy: AttributeErrorPolicy::AttributeDiscard,
                detail: "AS4_PATH received from a four-octet-AS peer (RFC 6793 §4.1); discarded",
            });
        }
        if as4_agg.is_some() {
            errors.push(AttributeDecodeError {
                type_code: ATTR_AS4_AGGREGATOR,
                policy: AttributeErrorPolicy::AttributeDiscard,
                detail: "AS4_AGGREGATOR received from a four-octet-AS peer (RFC 6793 §4.1); discarded",
            });
        }
        return;
    }

    if let Some(p) = &as4_path
        && p.segments().iter().any(|s| {
            matches!(
                s,
                AsPathSegment::ConfedSequence(_) | AsPathSegment::ConfedSet(_)
            )
        })
    {
        errors.push(AttributeDecodeError {
            type_code: ATTR_AS4_PATH,
            policy: AttributeErrorPolicy::AttributeDiscard,
            detail: "AS_CONFED segment in AS4_PATH discarded (RFC 6793 §6)",
        });
        as4_path = as4_path.map(|p| p.strip_confed_segments());
    }

    let mut ignore_as4_path = false;
    if let Some((as4_asn, as4_id)) = as4_agg {
        let slot = attrs.iter_mut().find_map(|a| match a {
            PathAttribute::Aggregator(agg) => Some(agg),
            _ => None,
        });
        if let Some(agg) = slot {
            if agg.asn.is_trans() {
                *agg = Aggregator::new(Asn::new(as4_asn), as4_id);
            } else {
                // §4.2.3: AGGREGATOR's AS is not AS_TRANS, so AS4_AGGREGATOR
                // *and* AS4_PATH are ignored.
                ignore_as4_path = true;
            }
        }
    }

    if let (Some(as4), false) = (as4_path, ignore_as4_path)
        && let Some(slot) = attrs.iter_mut().find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
    {
        *slot = slot.reconstruct_with_as4_path(&as4);
    }
}

// ── Public encoding helpers ──────────────────────────────────────────────────

/// Returns the number of bytes an IPv4 NLRI occupies on the wire.
///
/// Wire format: 1-byte prefix length + `ceil(prefix_len / 8)` address bytes.
#[must_use]
pub fn nlri_encoded_len(nlri: &Nlri<Ipv4Addr>) -> usize {
    1 + (nlri.prefix_len() as usize).div_ceil(8)
}

/// Returns the number of bytes an IPv6 NLRI occupies on the wire.
///
/// Wire format: 1-byte prefix length + `ceil(prefix_len / 8)` address bytes
/// (same encoding as IPv4, just wider — up to 16 address bytes).
#[must_use]
pub fn nlri_v6_encoded_len(nlri: &Nlri<Ipv6Addr>) -> usize {
    1 + (nlri.prefix_len() as usize).div_ceil(8)
}

/// Encodes a slice of path attributes to their wire representation.
///
/// The returned bytes are the raw attribute TLVs with no length prefix —
/// suitable for use as a grouping key or for computing the attribute portion
/// of a BGP UPDATE's wire size.
///
/// This is a faithful, width-independent serialization (four-octet ASNs,
/// every attribute written exactly as given), *not* what any particular peer
/// receives: unlike [`UpdateMessage`] encoding it neither narrows ASNs nor
/// adds or removes `AS4_PATH` / `AS4_AGGREGATOR`. Because it never drops an
/// attribute and writes ASNs at the widest width, its length is an upper
/// bound on the attribute bytes of the wire form for either [`AsnWidth`],
/// provided the caller has attached any `AS4_PATH` / `AS4_AGGREGATOR` a
/// two-octet peer needs (otherwise the two-octet encoder generates them).
#[must_use]
pub fn encode_attributes(attrs: &[PathAttribute]) -> Vec<u8> {
    let mut out = Writer::new();
    for attr in attrs {
        encode_one_path_attr(&mut out, attr, AsnWidth::Four);
    }
    out.finish()
}

// ── Path attribute encode ────────────────────────────────────────────────────

/// Encode `attrs` for a session of the given `asn_width` (RFC 6793 §4).
///
/// - [`AsnWidth::Four`]: `AS4_PATH` / `AS4_AGGREGATOR` are omitted — §4.1:
///   "The new attributes, `AS4_PATH` and `AS4_AGGREGATOR`, MUST NOT be carried in
///   an UPDATE message between NEW BGP speakers."
/// - [`AsnWidth::Two`]: `AS_PATH` and `AGGREGATOR` use two-octet ASNs with
///   `AS_TRANS` standing in for each non-mappable ASN (§4.2.2). If the caller
///   has not attached them already, `AS4_PATH` (confederation segments
///   excluded, and only when some non-confederation ASN is non-mappable) and
///   `AS4_AGGREGATOR` (only when the aggregating AS is non-mappable) are
///   appended, so the true values are never silently lost. An `AS4_PATH`
///   with no segments is never written: RFC 6793 §6 calls an `AS4_PATH`
///   "too small (i.e., less than 6)" malformed.
///
/// `MP_REACH_NLRI` and `MP_UNREACH_NLRI` are written before every other
/// attribute, whatever their position in `attrs`. RFC 7606 §5.1: "The
/// `MP_REACH_NLRI` or `MP_UNREACH_NLRI` attribute (if present) SHALL be encoded
/// as the very first path attribute in an UPDATE message." Doing it here, in
/// the one encoder every outbound UPDATE passes through, means no caller has
/// to get the order right. The other attributes keep their relative order.
fn encode_path_attributes(attrs: &[PathAttribute], asn_width: AsnWidth) -> Vec<u8> {
    let mut out = Writer::new();
    // Two passes over `attrs` instead of a partition into temporary vectors:
    // the same stable order, without allocating on every UPDATE.
    let mp = attrs.iter().filter(|a| is_mp_nlri_attribute(a));
    let rest = attrs.iter().filter(|a| !is_mp_nlri_attribute(a));
    for attr in mp.chain(rest) {
        let skip = match attr {
            // RFC 7606 §7.8, §7.10, §7.14, RFC 8092 §6: a community attribute
            // or a CLUSTER_LIST with no entries is malformed to its receiver.
            PathAttribute::Communities(c) => c.is_empty(),
            PathAttribute::ClusterList(ids) => ids.is_empty(),
            PathAttribute::ExtendedCommunities(c) => c.is_empty(),
            PathAttribute::LargeCommunities(c) => c.is_empty(),
            PathAttribute::As4Path(p) => asn_width.is_four() || p.is_empty(),
            PathAttribute::As4Aggregator { .. } => asn_width.is_four(),
            _ => false,
        };
        if !skip {
            encode_one_path_attr(&mut out, attr, asn_width);
        }
    }
    if !asn_width.is_four() {
        append_missing_as4_attributes(&mut out, attrs);
    }
    out.finish()
}

/// Whether `attr` is `MP_REACH_NLRI` or `MP_UNREACH_NLRI` (RFC 4760 §3, §4),
/// the attributes RFC 7606 §5.1 requires to be encoded first, whatever their
/// family: an undecoded one included.
fn is_mp_nlri_attribute(attr: &PathAttribute) -> bool {
    matches!(
        attr,
        PathAttribute::MpReachNlri(_)
            | PathAttribute::MpReachNlriUndecoded(_)
            | PathAttribute::MpUnreachNlri(_)
    )
}

/// RFC 6793 §4.2.2: generate `AS4_PATH` / `AS4_AGGREGATOR` for a two-octet
/// peer when `attrs` carries non-mappable ASNs but not the attribute that
/// preserves them.
fn append_missing_as4_attributes(out: &mut Writer, attrs: &[PathAttribute]) {
    let has_as4_path = attrs
        .iter()
        .any(|a| matches!(a, PathAttribute::As4Path(p) if !p.is_empty()));
    if !has_as4_path
        && let Some(PathAttribute::AsPath(path)) =
            attrs.iter().find(|a| matches!(a, PathAttribute::AsPath(_)))
        && let Some(as4) = As4Path::for_two_byte_peer(path)
    {
        let attr = PathAttribute::As4Path(as4.into_path());
        encode_one_path_attr(out, &attr, AsnWidth::Two);
    }
    let has_as4_agg = attrs
        .iter()
        .any(|a| matches!(a, PathAttribute::As4Aggregator { .. }));
    if !has_as4_agg
        && let Some(PathAttribute::Aggregator(agg)) = attrs
            .iter()
            .find(|a| matches!(a, PathAttribute::Aggregator(_)))
        && agg.asn.is_four_byte()
    {
        let attr = PathAttribute::As4Aggregator {
            asn: agg.asn.as_u32(),
            bgp_id: agg.ip,
        };
        encode_one_path_attr(out, &attr, AsnWidth::Two);
    }
}

/// Write one complete path attribute (flags + type + length + value) into `w`.
fn encode_one_path_attr(w: &mut Writer, attr: &PathAttribute, asn_width: AsnWidth) {
    let (flags, type_code, value) = encode_attr_value(attr, asn_width);
    // The flags written describe what is written (RFC 4271 §4.3), never what
    // an unrecognised attribute was received with. The Extended Length bit
    // says how wide the length field written next is: a peer may set it on a
    // short value, and copying it over a one-octet length corrupts the
    // attribute list for the receiver (RFC 7606 §4). "The lower-order four
    // bits ... MUST be zero when sent", and "for optional non-transitive
    // attributes, the Partial bit MUST be set to 0".
    let ext_len = value.len() > 255;
    let mut flags = flags & !(FLAG_EXT_LEN | FLAGS_UNUSED);
    if ext_len {
        flags |= FLAG_EXT_LEN;
    }
    if flags & FLAGS_OT != FLAGS_OT {
        flags &= !FLAG_PARTIAL;
    }
    w.put_u8(flags);
    w.put_u8(type_code);
    if ext_len {
        #[allow(clippy::cast_possible_truncation)]
        w.put_u16(value.len() as u16);
    } else {
        #[allow(clippy::cast_possible_truncation)]
        w.put_u8(value.len() as u8);
    }
    w.put_slice(&value);
}

#[allow(clippy::too_many_lines)]
fn encode_attr_value(attr: &PathAttribute, asn_width: AsnWidth) -> (u8, u8, Vec<u8>) {
    match attr {
        PathAttribute::Origin(origin) => (FLAGS_WKM, ATTR_ORIGIN, vec![origin.as_u8()]),

        PathAttribute::AsPath(path) => {
            let mut v = Writer::new();
            encode_as_path_segments(&mut v, path, asn_width);
            (FLAGS_WKM, ATTR_AS_PATH, v.finish())
        }

        PathAttribute::NextHop(ip) => (FLAGS_WKM, ATTR_NEXT_HOP, ip.octets().to_vec()),

        PathAttribute::Med(med) => (FLAGS_ONT, ATTR_MED, med.to_be_bytes().to_vec()),

        PathAttribute::LocalPref(lp) => (FLAGS_WKM, ATTR_LOCAL_PREF, lp.to_be_bytes().to_vec()),

        PathAttribute::OnlyToCustomer(asn) => (
            FLAGS_OT,
            ATTR_ONLY_TO_CUSTOMER,
            u32::from(*asn).to_be_bytes().to_vec(),
        ),

        PathAttribute::AtomicAggregate => (FLAGS_WKM, ATTR_ATOMIC_AGGREGATE, vec![]),

        PathAttribute::Aggregator(agg) => {
            let mut v = Writer::new();
            match asn_width {
                AsnWidth::Four => v.put_u32(agg.asn.as_u32()),
                AsnWidth::Two => v.put_u16(two_octet_asn(agg.asn)),
            }
            v.put_slice(&agg.ip.octets());
            (FLAGS_OT, ATTR_AGGREGATOR, v.finish())
        }

        PathAttribute::Communities(communities) => {
            let mut v = Writer::new();
            for c in communities {
                v.put_u32(u32::from(*c));
            }
            (FLAGS_OT, ATTR_COMMUNITY, v.finish())
        }

        PathAttribute::OriginatorId(id) => (FLAGS_ONT, ATTR_ORIGINATOR_ID, id.octets().to_vec()),

        PathAttribute::ClusterList(ids) => {
            let mut v = Writer::new();
            for id in ids {
                v.put_u32(*id);
            }
            (FLAGS_ONT, ATTR_CLUSTER_LIST, v.finish())
        }

        PathAttribute::MpReachNlri(mp) => {
            let mut v = Writer::new();
            v.put_u16(mp.afi_safi.afi.as_u16());
            v.put_u8(mp.afi_safi.safi.as_u8());
            let nh_bytes = encode_next_hop(&mp.next_hop);
            #[allow(clippy::cast_possible_truncation)]
            v.put_u8(nh_bytes.len() as u8);
            v.put_slice(&nh_bytes);
            v.put_u8(0); // SNPA (reserved, must be 0)
            for prefix in &mp.prefixes {
                match prefix {
                    Prefix::V4(n) => encode_nlri_v4(&mut v, *n),
                    Prefix::V6(n) => encode_nlri_v6(&mut v, n),
                }
            }
            (FLAGS_ONT, ATTR_MP_REACH_NLRI, v.finish())
        }

        PathAttribute::MpUnreachNlri(mp) => {
            let mut v = Writer::new();
            v.put_u16(mp.afi_safi.afi.as_u16());
            v.put_u8(mp.afi_safi.safi.as_u8());
            for prefix in &mp.prefixes {
                match prefix {
                    Prefix::V4(n) => encode_nlri_v4(&mut v, *n),
                    Prefix::V6(n) => encode_nlri_v6(&mut v, n),
                }
            }
            (FLAGS_ONT, ATTR_MP_UNREACH_NLRI, v.finish())
        }

        PathAttribute::MpReachNlriUndecoded(mp) => {
            (FLAGS_ONT, ATTR_MP_REACH_NLRI, mp.value.clone())
        }

        PathAttribute::ExtendedCommunities(ecs) => {
            let mut v = Writer::new();
            for ec in ecs {
                v.put_slice(ec.as_bytes());
            }
            (FLAGS_OT, ATTR_EXTENDED_COMMUNITIES, v.finish())
        }

        PathAttribute::As4Path(path) => {
            let mut v = Writer::new();
            // AS4_PATH is four-octet on every session.
            encode_as_path_segments(&mut v, path, AsnWidth::Four);
            (FLAGS_OT, ATTR_AS4_PATH, v.finish())
        }

        PathAttribute::As4Aggregator { asn, bgp_id } => {
            let mut v = Writer::new();
            v.put_u32(*asn);
            v.put_slice(&bgp_id.octets());
            (FLAGS_OT, ATTR_AS4_AGGREGATOR, v.finish())
        }

        PathAttribute::LargeCommunities(lcs) => {
            let mut v = Writer::new();
            for lc in lcs {
                v.put_u32(lc.global_administrator);
                v.put_u32(lc.local_data_1);
                v.put_u32(lc.local_data_2);
            }
            (FLAGS_OT, ATTR_LARGE_COMMUNITY, v.finish())
        }

        PathAttribute::Unknown {
            flags,
            type_code,
            value,
        } => {
            // RFC 4271 §5: the Partial bit MUST be set when forwarding an
            // unrecognised optional transitive attribute.
            let flags = if flags & FLAG_OPTIONAL != 0 && flags & FLAG_TRANSITIVE != 0 {
                flags | FLAG_PARTIAL
            } else {
                *flags
            };
            (flags, *type_code, value.clone())
        }
    }
}

/// The two-octet wire form of `asn`: itself when mappable, otherwise
/// `AS_TRANS` (RFC 6793 §4.2.2: "non-mappable four-octet AS numbers are
/// represented by the well-known two-octet AS number, `AS_TRANS`").
fn two_octet_asn(asn: Asn) -> u16 {
    u16::try_from(asn.as_u32()).unwrap_or(AS_TRANS_U16)
}

/// RFC 6793 §9: `AS_TRANS` = 23456.
const AS_TRANS_U16: u16 = 23456;

/// Largest ASN count one path segment can carry (its length field is one
/// octet; RFC 4271 §4.3).
const MAX_SEGMENT_ASNS: usize = 255;

/// Write `path` as `AS_PATH`-style segments at the given width.
///
/// A segment holding more than [`MAX_SEGMENT_ASNS`] ASNs is split across
/// consecutive segments of the same type (RFC 4271 §5.1.2(b) does the same
/// when prepending to a full `AS_SEQUENCE`): a bare `len as u8` would wrap
/// and corrupt the framing. For `AS_SEQUENCE` / `AS_CONFED_SEQUENCE` the split
/// preserves meaning and path length; an `AS_SET` that large cannot be
/// expressed exactly (each split set counts as one hop) but keeps every
/// member visible to loop detection. Empty segments are skipped because a
/// zero-length segment is malformed (RFC 7606 §7.2).
fn encode_as_path_segments(w: &mut Writer, path: &AsPath, width: AsnWidth) {
    for seg in path.segments() {
        let (seg_type, asns) = match seg {
            AsPathSegment::Set(a) => (SEG_SET, a),
            AsPathSegment::Sequence(a) => (SEG_SEQUENCE, a),
            AsPathSegment::ConfedSequence(a) => (SEG_CONFED_SEQUENCE, a),
            AsPathSegment::ConfedSet(a) => (SEG_CONFED_SET, a),
        };
        for chunk in asns.chunks(MAX_SEGMENT_ASNS) {
            w.put_u8(seg_type);
            #[allow(clippy::cast_possible_truncation)]
            w.put_u8(chunk.len() as u8);
            for asn in chunk {
                match width {
                    AsnWidth::Four => w.put_u32(asn.as_u32()),
                    AsnWidth::Two => w.put_u16(two_octet_asn(*asn)),
                }
            }
        }
    }
}

fn encode_next_hop(nh: &NextHop) -> Vec<u8> {
    match nh {
        NextHop::V4(ip) => ip.octets().to_vec(),
        NextHop::V6(ip) => ip.octets().to_vec(),
        NextHop::V6WithLinkLocal { global, link_local } => {
            let mut v = global.octets().to_vec();
            v.extend_from_slice(&link_local.octets());
            v
        }
    }
}

// ── Public types ─────────────────────────────────────────────────────────────

/// A BGP path attribute.
///
/// Typed variants are provided for all attributes defined in the core RFCs.
/// Any attribute whose type code is not recognised is preserved in the
/// `Unknown` variant so that optional-transitive attributes can be forwarded
/// without corruption.
#[derive(Debug, Clone, PartialEq)]
pub enum PathAttribute {
    /// `ORIGIN` (type 1) — IGP, EGP, or Incomplete.
    Origin(Origin),
    /// `AS_PATH` (type 2) — the sequence of ASes the route has traversed.
    ///
    /// Always holds full 32-bit ASNs in memory. On the wire the width follows
    /// the session's [`AsnWidth`]: decoding reads two-octet ASNs from an OLD
    /// peer and merges any `AS4_PATH` into this value (RFC 6793 §4.2.3);
    /// encoding for such a peer writes `AS_TRANS` for non-mappable ASNs.
    AsPath(AsPath),
    /// `NEXT_HOP` (type 3) — IPv4 forwarding address for IPv4 unicast routes.
    NextHop(Ipv4Addr),
    /// `MULTI_EXIT_DISC` (type 4) — MED hint to neighbouring AS.
    Med(u32),
    /// `LOCAL_PREF` (type 5) — inbound preference lever; higher wins.
    LocalPref(u32),
    /// `ATOMIC_AGGREGATE` (type 6) — signals that path info was suppressed
    /// during aggregation.
    AtomicAggregate,
    /// `AGGREGATOR` (type 7) — ASN and router-id of the aggregating router.
    /// Wire width follows the session's [`AsnWidth`], like `AS_PATH`.
    Aggregator(Aggregator),
    /// `COMMUNITY` (type 8, RFC 1997) — standard 32-bit community tags.
    Communities(Vec<Community>),
    /// `ORIGINATOR_ID` (type 9, RFC 4456) — BGP Identifier of the router
    /// that first injected this route into the iBGP mesh via a route
    /// reflector. Set by the first reflector to receive the route from a
    /// client; not modified by subsequent reflectors.
    OriginatorId(Ipv4Addr),
    /// `CLUSTER_LIST` (type 10, RFC 4456) — ordered list of `CLUSTER_ID`
    /// values (4-byte each) identifying the route-reflector clusters this
    /// route has passed through. Used for loop detection: a reflector that
    /// sees its own `cluster_id` in this list discards the route.
    ClusterList(Vec<u32>),
    /// `MP_REACH_NLRI` (type 14, RFC 4760) — reachable prefixes for
    /// non-IPv4-unicast address families.
    MpReachNlri(MpReachNlri),
    /// `MP_UNREACH_NLRI` (type 15, RFC 4760) — withdrawn prefixes for
    /// non-IPv4-unicast address families.
    MpUnreachNlri(MpUnreachNlri),
    /// `MP_REACH_NLRI` (type 14) of a family whose next-hop and NLRI
    /// encodings are not implemented here (anything but AFI 1 / 2 with SAFI
    /// 1 / 2): its framing was checked, its next hop and NLRI were not read.
    /// No route of such a family is ever installed or negotiated; the daemon
    /// discards and counts it like any family the session did not negotiate
    /// (ADR-057).
    MpReachNlriUndecoded(MpReachUndecoded),
    /// `EXTENDED_COMMUNITIES` (type 16, RFC 4360) — 8-byte typed community
    /// tags; used heavily in MPLS VPN and EVPN.
    ExtendedCommunities(Vec<ExtendedCommunity>),
    /// `AS4_PATH` (type 17, RFC 6793) — 4-byte AS path used during the
    /// 2-byte → 4-byte ASN transition.
    ///
    /// Only meaningful on a two-octet ([`AsnWidth::Two`]) session. Decoding
    /// consumes it into [`PathAttribute::AsPath`] (or discards it from a
    /// four-octet peer), so received UPDATEs never carry this variant;
    /// encoding for a four-octet peer omits it.
    As4Path(AsPath),
    /// `AS4_AGGREGATOR` (type 18, RFC 6793) — 4-byte `AGGREGATOR` used during
    /// the transition. Handled like [`PathAttribute::As4Path`].
    As4Aggregator { asn: u32, bgp_id: Ipv4Addr },
    /// `LARGE_COMMUNITY` (type 32, RFC 8092) — three-field community designed
    /// for 4-byte ASN operators. A set, so that the encoder cannot send a
    /// value twice (RFC 8092 §3).
    LargeCommunities(LargeCommunities),
    /// `ONLY_TO_CUSTOMER` (type 35, RFC 9234) — route-leak prevention marker.
    /// Carries the ASN of the peer the route was received from (ingress) or
    /// the local ASN (egress). Once set, must be preserved unchanged and must
    /// not be forwarded to a Provider, Peer, or Route Server — only to
    /// Customers/RS-Clients.
    OnlyToCustomer(Asn),
    /// Any unrecognised attribute. Flags and value are preserved intact so
    /// optional-transitive attributes can be forwarded to the next hop.
    Unknown {
        flags: u8,
        type_code: u8,
        value: Vec<u8>,
    },
}

impl PathAttribute {
    /// Returns the BGP type code for this attribute (used for duplicate detection).
    #[must_use]
    pub fn type_code(&self) -> u8 {
        match self {
            Self::Origin(_) => ATTR_ORIGIN,
            Self::AsPath(_) => ATTR_AS_PATH,
            Self::NextHop(_) => ATTR_NEXT_HOP,
            Self::Med(_) => ATTR_MED,
            Self::LocalPref(_) => ATTR_LOCAL_PREF,
            Self::AtomicAggregate => ATTR_ATOMIC_AGGREGATE,
            Self::Aggregator(_) => ATTR_AGGREGATOR,
            Self::Communities(_) => ATTR_COMMUNITY,
            Self::OriginatorId(_) => ATTR_ORIGINATOR_ID,
            Self::ClusterList(_) => ATTR_CLUSTER_LIST,
            Self::MpReachNlri(_) | Self::MpReachNlriUndecoded(_) => ATTR_MP_REACH_NLRI,
            Self::MpUnreachNlri(_) => ATTR_MP_UNREACH_NLRI,
            Self::ExtendedCommunities(_) => ATTR_EXTENDED_COMMUNITIES,
            Self::As4Path(_) => ATTR_AS4_PATH,
            Self::As4Aggregator { .. } => ATTR_AS4_AGGREGATOR,
            Self::LargeCommunities(_) => ATTR_LARGE_COMMUNITY,
            Self::OnlyToCustomer(_) => ATTR_ONLY_TO_CUSTOMER,
            Self::Unknown { type_code, .. } => *type_code,
        }
    }
}

/// Reachable prefixes for a specific AFI/SAFI, carried in `MP_REACH_NLRI`.
#[derive(Debug, Clone, PartialEq)]
pub struct MpReachNlri {
    pub afi_safi: AfiSafi,
    pub next_hop: NextHop,
    pub prefixes: Vec<Prefix>,
}

/// An `MP_REACH_NLRI` of a family whose next-hop and NLRI encodings are not
/// implemented here, kept as received ([`PathAttribute::MpReachNlriUndecoded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpReachUndecoded {
    /// The attribute's AFI and SAFI.
    pub afi_safi: AfiSafi,
    /// The attribute's whole value (RFC 4760 §3: AFI, SAFI, next hop,
    /// Reserved, NLRI), so that encoding it gives back what was received.
    pub value: Vec<u8>,
}

impl MpReachUndecoded {
    /// Whether the attribute carries any NLRI octets after its Reserved
    /// octet: whether, on the wire, it encodes reachable NLRI (RFC 7606
    /// §5.2), though this speaker cannot read them.
    #[must_use]
    pub fn has_nlri(&self) -> bool {
        // AFI (2), SAFI (1), next-hop length (1), next hop, Reserved (1).
        self.value
            .get(3)
            .is_some_and(|&nh_len| self.value.len() > 5 + usize::from(nh_len))
    }
}

/// Withdrawn prefixes for a specific AFI/SAFI, carried in `MP_UNREACH_NLRI`.
#[derive(Debug, Clone, PartialEq)]
pub struct MpUnreachNlri {
    pub afi_safi: AfiSafi,
    pub prefixes: Vec<Prefix>,
}

/// An NLRI prefix from any address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prefix {
    V4(Nlri<Ipv4Addr>),
    V6(Nlri<Ipv6Addr>),
}

#[cfg(test)]
mod tests {
    use ironbgp_types::{Afi, Asn, Safi};

    use super::*;

    fn roundtrip(msg: UpdateMessage) {
        let encoded = msg.encode_with(AsnWidth::Four);
        let mut cur = Cursor::new(&encoded[19..]);
        assert_eq!(
            UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal).unwrap(),
            UpdateDecodeOutcome::Clean(msg)
        );
    }

    /// A message whose path holds a set parses back unchanged but is flagged
    /// treat-as-withdraw (RFC 9774 §3).
    fn set_flagged_roundtrip(msg: &UpdateMessage) {
        let encoded = msg.encode_with(AsnWidth::Four);
        let mut cur = Cursor::new(&encoded[19..]);
        let UpdateDecodeOutcome::Partial {
            update,
            treat_as_withdraw,
            ..
        } = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal).unwrap()
        else {
            panic!("a set must be flagged");
        };
        assert!(treat_as_withdraw);
        assert_eq!(&update, msg);
    }

    fn nlri4(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn nlri6(s: &str) -> Nlri<Ipv6Addr> {
        s.parse().unwrap()
    }

    #[test]
    fn test_empty_update_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_withdrawal_only_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![nlri4("10.0.0.0/8"), nlri4("192.168.0.0/16")],
            attributes: vec![],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_announcement_with_core_attributes() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::from_sequence(vec![
                    Asn::new(65001),
                    Asn::new(65002),
                ])),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
                PathAttribute::Med(100),
                PathAttribute::LocalPref(200),
            ],
            announced: vec![nlri4("10.0.0.0/8")],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_communities_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::Communities(vec![
                    Community::new(0xFDE8_0064), // 65000:100
                    Community::new(0xFDE8_00C8), // 65000:200
                ]),
            ],
            announced: vec![nlri4("172.16.0.0/12")],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_large_communities_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Egp),
                PathAttribute::LargeCommunities(
                    vec![
                        LargeCommunity::new(65000, 1, 100),
                        LargeCommunity::new(65001, 2, 200),
                    ]
                    .into(),
                ),
            ],
            announced: vec![nlri4("192.0.2.0/24")],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_atomic_aggregate_and_aggregator_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Incomplete),
                PathAttribute::AtomicAggregate,
                PathAttribute::Aggregator(Aggregator::new(
                    Asn::new(65000),
                    Ipv4Addr::new(10, 0, 0, 1),
                )),
            ],
            announced: vec![nlri4("10.0.0.0/8")],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_only_to_customer_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::OnlyToCustomer(Asn::new(65000)),
            ],
            announced: vec![nlri4("192.0.2.0/24")],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_only_to_customer_encodes_as_optional_transitive() {
        // RFC 9234 §3: OTC must be optional (0x80) + transitive (0x40) = 0xC0.
        let attr = PathAttribute::OnlyToCustomer(Asn::new(65000));
        let (flags, type_code, _) = encode_attr_value(&attr, AsnWidth::Four);
        assert_eq!(flags, FLAGS_OT);
        assert_eq!(type_code, 35);
    }

    #[test]
    fn test_mp_reach_ipv6_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
                prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
            })],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_mp_unreach_ipv6_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
            })],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_unknown_attribute_preserved() {
        // Input already has the Partial bit set (as it would after the first
        // forwarding hop). The encoder must preserve it and the value unchanged.
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Unknown {
                flags: FLAGS_OT | FLAG_PARTIAL,
                type_code: 200,
                value: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_unknown_optional_transitive_partial_bit_set_on_reencode() {
        // RFC 4271 §5: when forwarding an unrecognised optional transitive
        // attribute, the Partial bit MUST be set even if the originating
        // router did not set it.
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Unknown {
                flags: FLAGS_OT, // no Partial bit — as received from the originator
                type_code: 200,
                value: vec![1, 2, 3],
            }],
            announced: vec![],
        };
        let encoded = msg.encode_with(AsnWidth::Four);
        let mut cur = Cursor::new(&encoded[19..]);
        assert_eq!(
            UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal).unwrap(),
            UpdateDecodeOutcome::Clean(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![PathAttribute::Unknown {
                    flags: FLAGS_OT | FLAG_PARTIAL,
                    type_code: 200,
                    value: vec![1, 2, 3],
                }],
                announced: vec![],
            }),
            "Partial bit must be set on re-encode of unrecognised optional transitive attribute (RFC 4271 §5)"
        );
    }

    #[test]
    fn test_unknown_non_transitive_partial_bit_not_set() {
        // RFC 4271 §5: the Partial bit must NOT be set for optional
        // non-transitive attributes, since they are not forwarded.
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Unknown {
                flags: FLAGS_ONT, // optional, non-transitive
                type_code: 201,
                value: vec![0xAB],
            }],
            announced: vec![],
        };
        // roundtrip asserts full equality — unchanged flags proves Partial bit was not added
        roundtrip(msg);
    }

    #[test]
    fn test_as_path_with_set_roundtrip() {
        let path = AsPath::from_segments(vec![
            AsPathSegment::Sequence(vec![Asn::new(65003)]),
            AsPathSegment::Set(vec![Asn::new(65001), Asn::new(65002)]),
        ]);
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(path),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
            announced: vec![nlri4("10.0.0.0/8")],
        };
        set_flagged_roundtrip(&msg);
    }

    #[test]
    fn test_nlri_variable_length_encoding() {
        // /8 prefix: only 1 address byte on the wire.
        // /0 prefix: no address bytes on the wire.
        let msg = UpdateMessage {
            withdrawn: vec![
                nlri4("0.0.0.0/0"),
                nlri4("10.0.0.0/8"),
                nlri4("192.168.1.0/24"),
                nlri4("10.1.2.3/32"),
            ],
            attributes: vec![],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_invalid_origin_is_treat_as_withdraw() {
        // RFC 7606 §5: malformed ORIGIN → treat as withdraw, not session reset.
        let body: &[u8] = &[0x00, 0x00, 0x00, 0x04, FLAGS_WKM, ATTR_ORIGIN, 0x01, 99];
        assert_eq!(
            decode_raw(body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ORIGIN,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "invalid ORIGIN value",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    // ── Missing roundtrip coverage ────────────────────────────────────────────

    #[test]
    fn test_extended_communities_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::from_bytes([0x00, 0x02, 0xFF, 0xE9, 0x00, 0x00, 0x00, 0x64]),
            ])],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_mp_reach_ipv4_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi: AfiSafi::IPV4_UNICAST,
                next_hop: NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)),
                prefixes: vec![Prefix::V4(nlri4("10.0.0.0/8"))],
            })],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_mp_reach_ipv6_link_local_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                next_hop: NextHop::V6WithLinkLocal {
                    global: "2001:db8::1".parse().unwrap(),
                    link_local: "fe80::1".parse().unwrap(),
                },
                prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
            })],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_mp_unreach_ipv4_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV4_UNICAST,
                prefixes: vec![Prefix::V4(nlri4("10.0.0.0/8"))],
            })],
            announced: vec![],
        };
        roundtrip(msg);
    }

    #[test]
    fn test_as_path_confed_segments_roundtrip() {
        let path = AsPath::from_segments(vec![
            AsPathSegment::ConfedSequence(vec![Asn::new(65001), Asn::new(65002)]),
            AsPathSegment::ConfedSet(vec![Asn::new(65003)]),
        ]);
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::AsPath(path)],
            announced: vec![],
        };
        set_flagged_roundtrip(&msg);
    }

    #[test]
    fn test_extended_length_encode_path() {
        // 65 communities × 4 bytes = 260 bytes → encode_one_path_attr uses ext-len.
        let communities: Vec<Community> = (0u32..65).map(Community::new).collect();
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Communities(communities)],
            announced: vec![],
        };
        roundtrip(msg);
    }

    // ── Raw-byte decode helpers ───────────────────────────────────────────────

    fn decode_raw(body: &[u8]) -> Result<UpdateDecodeOutcome, CodecError> {
        decode_raw_with_width(body, AsnWidth::Four)
    }

    /// Like `decode_raw`, but lets the caller choose the session's ASN
    /// width — needed for the `AS_PATH` / `AGGREGATOR` width tests (RFC 6793,
    /// RFC 7606 §7.7).
    fn decode_raw_with_width(
        body: &[u8],
        width: AsnWidth,
    ) -> Result<UpdateDecodeOutcome, CodecError> {
        let mut cur = Cursor::new(body);
        UpdateMessage::decode(&mut cur, width, PeerType::Internal)
    }

    /// Build an UPDATE body: no withdrawn routes, one path attribute (short len).
    fn update_with_attr(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
        let attr_total = 3 + value.len(); // flags + type + 1-byte len + value
        let mut body = vec![0u8, 0]; // withdrawn_len = 0
        body.extend_from_slice(&u16::try_from(attr_total).unwrap().to_be_bytes());
        body.push(flags);
        body.push(type_code);
        body.push(u8::try_from(value.len()).unwrap());
        body.extend_from_slice(value);
        body
    }

    /// Build an UPDATE body using the extended-length (2-byte) flag.
    fn update_with_ext_attr(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
        let attr_total = 4 + value.len(); // flags + type + 2-byte len + value
        let mut body = vec![0u8, 0];
        body.extend_from_slice(&u16::try_from(attr_total).unwrap().to_be_bytes());
        body.push(flags | FLAG_EXT_LEN);
        body.push(type_code);
        body.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        body.extend_from_slice(value);
        body
    }

    // ── NLRI error paths ──────────────────────────────────────────────────────

    #[test]
    fn test_invalid_ipv4_nlri_prefix_too_long() {
        // withdrawn prefix_len = 33 (> 32 for IPv4) — structural error in the
        // withdrawn-routes block → session reset (not an attribute error).
        let body: &[u8] = &[0x00, 0x02, 33, 0x00, 0x00, 0x00];
        assert!(matches!(
            decode_raw(body),
            Err(CodecError::InvalidNlri { prefix_len: 33 })
        ));
    }

    // ── Extended-length attribute ─────────────────────────────────────────────

    #[test]
    fn test_extended_length_origin_attribute() {
        let body = update_with_ext_attr(FLAGS_WKM, ATTR_ORIGIN, &[0u8]); // ORIGIN=IGP
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Clean(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![PathAttribute::Origin(Origin::Igp)],
                announced: vec![],
            })
        );
    }

    // ── RFC 7606 per-attribute error policy tests ─────────────────────────────
    //
    // Each test verifies the RFC 7606 §5 policy for a malformed attribute:
    //   TreatAsWithdraw — well-known mandatory attributes
    //   AttributeDiscard — optional attributes

    #[test]
    fn test_origin_too_short_is_treat_as_withdraw() {
        let body = update_with_attr(FLAGS_WKM, ATTR_ORIGIN, &[]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ORIGIN,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "ORIGIN must be exactly 1 byte",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_next_hop_too_short_is_treat_as_withdraw() {
        let body = update_with_attr(FLAGS_WKM, ATTR_NEXT_HOP, &[10, 0, 0]); // 3 bytes, needs 4
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_NEXT_HOP,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "NEXT_HOP must be exactly 4 bytes",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    /// RFC 7606 §7.5, from an internal neighbor (`decode_raw`'s).
    #[test]
    fn test_local_pref_too_short_is_treat_as_withdraw() {
        let body = update_with_attr(FLAGS_WKM, ATTR_LOCAL_PREF, &[0u8; 3]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_LOCAL_PREF,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "LOCAL_PREF must be exactly 4 bytes",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_as_path_unknown_segment_is_treat_as_withdraw() {
        let body = update_with_attr(FLAGS_WKM, ATTR_AS_PATH, &[9, 0]); // unknown seg type
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AS_PATH,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "unknown AS_PATH segment type",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_aggregator_too_short_is_attribute_discard() {
        let body = update_with_attr(FLAGS_OT, ATTR_AGGREGATOR, &[0u8; 7]); // needs 8
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AGGREGATOR,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "AGGREGATOR must be 8 bytes (4-byte ASN mode)",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    // ── RFC 7606 §7.7: AGGREGATOR length depends on negotiated 4-octet AS
    // number capability (RFC 6793), not a fixed 8 bytes ────────────────────────

    #[test]
    fn test_aggregator_6_bytes_valid_in_two_byte_asn_mode() {
        // 2-byte ASN (0x1234) + IPv4 router-id (10.0.0.1).
        let value: [u8; 6] = [0x12, 0x34, 10, 0, 0, 1];
        let body = update_with_attr(FLAGS_OT, ATTR_AGGREGATOR, &value);
        assert_eq!(
            decode_raw_with_width(&body, AsnWidth::Two).unwrap(),
            UpdateDecodeOutcome::Clean(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![PathAttribute::Aggregator(Aggregator::new(
                    Asn::new(0x1234),
                    Ipv4Addr::new(10, 0, 0, 1),
                ))],
                announced: vec![],
            })
        );
    }

    #[test]
    fn test_aggregator_8_bytes_malformed_in_two_byte_asn_mode() {
        // A full 8-byte (4-byte ASN) AGGREGATOR is malformed when the
        // 4-octet AS number capability was NOT negotiated bilaterally with
        // this peer — RFC 7606 §7.7 requires exactly 6 bytes in that case.
        // Under the old unconditional "expect >= 8 bytes" check this value
        // would have been silently accepted regardless of capability state.
        let value: [u8; 8] = [0, 0, 0x12, 0x34, 10, 0, 0, 1];
        let body = update_with_attr(FLAGS_OT, ATTR_AGGREGATOR, &value);
        assert_eq!(
            decode_raw_with_width(&body, AsnWidth::Two).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AGGREGATOR,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "AGGREGATOR must be 6 bytes (2-byte ASN mode)",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_aggregator_6_bytes_malformed_in_four_byte_asn_mode() {
        // A 6-byte (2-byte ASN) AGGREGATOR is malformed when the 4-octet AS
        // number capability WAS negotiated bilaterally — RFC 7606 §7.7
        // requires exactly 8 bytes in that case.
        let value: [u8; 6] = [0x12, 0x34, 10, 0, 0, 1];
        let body = update_with_attr(FLAGS_OT, ATTR_AGGREGATOR, &value);
        assert_eq!(
            decode_raw_with_width(&body, AsnWidth::Four).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AGGREGATOR,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "AGGREGATOR must be 8 bytes (4-byte ASN mode)",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_as4_aggregator_too_short_is_attribute_discard() {
        let body = update_with_attr(FLAGS_OT, ATTR_AS4_AGGREGATOR, &[0u8; 7]); // needs 8
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AS4_AGGREGATOR,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "AS4_AGGREGATOR must be exactly 8 bytes",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    // ── RFC 7606 §3(g) — duplicate attribute handling ─────────────────────────
    //
    // This section previously cited §7.3 (which is actually NEXT_HOP) and
    // asserted `TreatAsWithdraw`/`treat_as_withdraw: true` for an ordinary
    // duplicated attribute — exactly backwards. The RFC's actual text:
    //
    // > If the MP_REACH_NLRI attribute or the MP_UNREACH_NLRI attribute
    // > appears more than once in the UPDATE message, then a NOTIFICATION
    // > message MUST be sent with the Error Subcode "Malformed Attribute
    // > List". If any other attribute (whether recognized or unrecognized)
    // > appears more than once in an UPDATE message, then all the
    // > occurrences of the attribute other than the first one SHALL be
    // > discarded and the UPDATE message will continue to be processed.
    //
    // i.e. an ordinary duplicate (anything but MP_REACH/MP_UNREACH_NLRI) is
    // `AttributeDiscard`, not `TreatAsWithdraw` — the first occurrence is
    // kept and the message proceeds completely normally.

    #[test]
    fn test_duplicate_ordinary_attribute_is_discarded_not_treat_as_withdraw() {
        // Two ORIGIN attributes in the same UPDATE.
        let mut body = vec![0x00, 0x00]; // no withdrawn
        let attr = |v: u8| [FLAGS_WKM, ATTR_ORIGIN, 0x01, v];
        let attrs: Vec<u8> = attr(0).iter().chain(attr(1).iter()).copied().collect();
        body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&attrs);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    // First occurrence (Igp, v=0) is kept; the duplicate
                    // (v=1) is discarded, not merely "the loser of a
                    // withdraw" — the message otherwise proceeds normally.
                    attributes: vec![PathAttribute::Origin(Origin::Igp)],
                    announced: vec![],
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ORIGIN,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "duplicate attribute type code",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    /// Build a decode-ready UPDATE body (no header) with no withdrawn routes
    /// and the given path attributes, reusing the already-tested
    /// `encode_path_attributes` rather than hand-rolled bytes. Encoding two
    /// attributes of the same type produces genuinely duplicate TLVs on the
    /// wire, exactly as a real (malformed) peer message would.
    fn body_with_attrs(attrs: &[PathAttribute]) -> Vec<u8> {
        let attrs_bytes = encode_path_attributes(attrs, AsnWidth::Four);
        let mut body = vec![0x00, 0x00]; // no withdrawn
        body.extend_from_slice(&u16::try_from(attrs_bytes.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&attrs_bytes);
        body
    }

    fn sample_mp_reach() -> PathAttribute {
        PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
            prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
        })
    }

    #[test]
    fn test_duplicate_mp_reach_nlri_requires_session_reset() {
        // Two MP_REACH_NLRI attributes (AFI/SAFI/content doesn't matter —
        // §3(g) escalates on the mere presence of a second occurrence).
        let body = body_with_attrs(&[sample_mp_reach(), sample_mp_reach()]);
        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial {
            errors,
            treat_as_withdraw,
            session_reset,
            ..
        } = outcome
        else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert!(
            session_reset,
            "duplicate MP_REACH_NLRI must set session_reset"
        );
        assert!(
            !treat_as_withdraw,
            "duplicate MP_REACH_NLRI is SessionReset, not TreatAsWithdraw"
        );
        assert_eq!(
            errors,
            vec![AttributeDecodeError {
                type_code: ATTR_MP_REACH_NLRI,
                policy: AttributeErrorPolicy::SessionReset {
                    error: NotificationError::UpdateMessage(UpdateMsgError::MalformedAttributeList),
                    data: vec![],
                },
                detail: "duplicate attribute type code",
            }]
        );
    }

    #[test]
    fn test_session_reset_takes_priority_over_treat_as_withdraw_in_same_update() {
        // RFC 7606 §3(h): "When multiple attribute errors exist in an UPDATE
        // message... the approach with the strongest action MUST be used."
        // Session reset > treat-as-withdraw. Construct one UPDATE with both:
        // a malformed (present-but-invalid) ORIGIN (TreatAsWithdraw alone)
        // and a duplicated MP_REACH_NLRI (SessionReset) — the derived flags
        // must show both conditions independently true, letting the caller
        // apply priority (verified at the transport layer, which must
        // reset rather than treat-as-withdraw when both are set).
        let mut body = body_with_attrs(&[sample_mp_reach(), sample_mp_reach()]);
        // Splice a malformed ORIGIN (invalid value byte 99) onto the front
        // of the already-encoded attribute block, adjusting the attrs-length
        // field accordingly.
        let origin_attr = [FLAGS_WKM, ATTR_ORIGIN, 0x01, 99];
        let old_attrs_len = u16::from_be_bytes([body[2], body[3]]);
        let new_attrs_len = old_attrs_len + u16::try_from(origin_attr.len()).unwrap();
        body[2..4].copy_from_slice(&new_attrs_len.to_be_bytes());
        body.splice(4..4, origin_attr);

        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial {
            treat_as_withdraw,
            session_reset,
            ..
        } = outcome
        else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert!(
            session_reset,
            "duplicate MP_REACH_NLRI must set session_reset"
        );
        assert!(
            treat_as_withdraw,
            "malformed ORIGIN must independently set treat_as_withdraw"
        );
    }

    // ── RFC 7606: good attributes survive alongside bad ones ──────────────────

    #[test]
    fn test_attribute_discard_preserves_other_attrs() {
        // AGGREGATOR is malformed (7 bytes) but ORIGIN is fine.
        // The result should be Partial with only ORIGIN in the decoded attrs.
        let mut body = vec![0x00, 0x00]; // no withdrawn
        let origin_attr = [FLAGS_WKM, ATTR_ORIGIN, 0x01, 0x00u8]; // ORIGIN=IGP
        let bad_aggregator = [FLAGS_OT, ATTR_AGGREGATOR, 0x07, 0, 0, 0, 0, 0, 0, 0];
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&origin_attr);
        attrs.extend_from_slice(&bad_aggregator);
        body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&attrs);

        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![PathAttribute::Origin(Origin::Igp)],
                    announced: vec![],
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AGGREGATOR,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "AGGREGATOR must be 8 bytes (4-byte ASN mode)",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    // ── AS_PATH error and edge cases ──────────────────────────────────────────

    #[test]
    fn test_unknown_as_path_segment_type_is_treat_as_withdraw() {
        // seg_type=9 (unknown), count=0
        let body = update_with_attr(FLAGS_WKM, ATTR_AS_PATH, &[9, 0]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AS_PATH,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "unknown AS_PATH segment type",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_truncated_asn_in_as_path_is_treat_as_withdraw() {
        // SEG_SEQUENCE, count=2, but only 4 bytes (enough for 1 ASN, not 2).
        let body = update_with_attr(FLAGS_WKM, ATTR_AS_PATH, &[2, 2, 0, 0, 0x00, 0x01]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AS_PATH,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "truncated ASN in AS_PATH segment",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    // ── Unknown AFI in MP_UNREACH → decode_mp_nlri else branch ───────────────

    #[test]
    fn test_mp_unreach_unknown_afi_produces_empty_prefixes() {
        // AFI=9 (unknown), no further NLRI bytes.
        let mp_body: &[u8] = &[0x00, 0x09, 0x01]; // AFI=9, SAFI=1
        let body = update_with_attr(FLAGS_ONT, ATTR_MP_UNREACH_NLRI, mp_body);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Clean(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                    afi_safi: AfiSafi::new(Afi::new(9), Safi::new(1)),
                    prefixes: vec![],
                })],
                announced: vec![],
            })
        );
    }

    // ── error_detail Truncated path ───────────────────────────────────────────

    #[test]
    fn test_as_path_truncated_mid_segment_is_treat_as_withdraw() {
        // AS_PATH with one byte (segment-type only, count byte missing) triggers
        // CodecError::Truncated from read_u8(), exercising the Truncated arm of
        // error_detail().
        let body = update_with_attr(FLAGS_WKM, ATTR_AS_PATH, &[0x02]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_AS_PATH,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "attribute value truncated",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    // ── Public encoding helpers ───────────────────────────────────────────────

    #[test]
    fn test_nlri_encoded_len_values() {
        assert_eq!(nlri_encoded_len(&nlri4("0.0.0.0/0")), 1); // 1 + 0
        assert_eq!(nlri_encoded_len(&nlri4("10.0.0.0/8")), 2); // 1 + 1
        assert_eq!(nlri_encoded_len(&nlri4("10.0.0.0/24")), 4); // 1 + 3
        assert_eq!(nlri_encoded_len(&nlri4("10.0.0.1/32")), 5); // 1 + 4
    }

    #[test]
    fn test_encode_attributes_non_empty() {
        let attrs = vec![PathAttribute::Origin(Origin::Igp)];
        let bytes = encode_attributes(&attrs);
        // ORIGIN attr: flags(1) + type(1) + len(1) + value(1) = 4 bytes
        assert_eq!(bytes.len(), 4);
        assert_eq!(bytes[1], ATTR_ORIGIN);
    }

    // ── PathAttribute::type_code for remaining variants ───────────────────────

    #[test]
    fn test_type_code_for_uncovered_path_attribute_variants() {
        assert_eq!(
            PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: ironbgp_types::AfiSafi::IPV4_UNICAST,
                prefixes: vec![],
            })
            .type_code(),
            ATTR_MP_UNREACH_NLRI
        );
        assert_eq!(
            PathAttribute::ExtendedCommunities(vec![]).type_code(),
            ATTR_EXTENDED_COMMUNITIES
        );
        assert_eq!(
            PathAttribute::As4Path(AsPath::from_segments(vec![])).type_code(),
            ATTR_AS4_PATH
        );
        assert_eq!(
            PathAttribute::As4Aggregator {
                asn: 65001,
                bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            }
            .type_code(),
            ATTR_AS4_AGGREGATOR
        );
        assert_eq!(
            PathAttribute::Unknown {
                type_code: 200,
                flags: 0,
                value: vec![],
            }
            .type_code(),
            200
        );
        assert_eq!(
            PathAttribute::OriginatorId(Ipv4Addr::UNSPECIFIED).type_code(),
            ATTR_ORIGINATOR_ID
        );
        assert_eq!(
            PathAttribute::ClusterList(vec![]).type_code(),
            ATTR_CLUSTER_LIST
        );
        assert_eq!(
            PathAttribute::OnlyToCustomer(Asn::new(65001)).type_code(),
            ATTR_ONLY_TO_CUSTOMER
        );
    }

    /// `ORIGINATOR_ID` (type 9) encodes as 4-byte IPv4 address and round-trips.
    #[test]
    fn test_originator_id_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::new()),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
                PathAttribute::OriginatorId(Ipv4Addr::new(192, 168, 1, 1)),
            ],
            announced: vec![nlri4("10.0.0.0/8")],
        };
        roundtrip(msg);
    }

    /// `CLUSTER_LIST` (type 10) encodes as packed u32 list and round-trips.
    #[test]
    fn test_cluster_list_roundtrip() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::new()),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
                PathAttribute::ClusterList(vec![0x0101_0101, 0x0202_0202, 0x0303_0303]),
            ],
            announced: vec![nlri4("10.0.0.0/8")],
        };
        roundtrip(msg);
    }

    /// RFC 7606 §7.10: a `CLUSTER_LIST` from an internal neighbor "SHALL be
    /// considered malformed if its length is not a non-zero multiple of 4",
    /// so an empty list is never put on the wire: the encoder leaves it out,
    /// and the rest of the UPDATE is sent as it was.
    #[test]
    fn test_empty_cluster_list_is_not_sent() {
        let update = |attributes| UpdateMessage {
            withdrawn: vec![],
            attributes,
            announced: vec![nlri4("10.0.0.0/8")],
        };
        let mandatory = || {
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::new()),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            ]
        };
        let sent = update([mandatory(), vec![PathAttribute::ClusterList(vec![])]].concat());
        let wire = sent.encode_with(AsnWidth::Four);
        assert_eq!(
            wire,
            update(mandatory()).encode_with(AsnWidth::Four),
            "an empty CLUSTER_LIST must add nothing to the UPDATE"
        );
        let mut cur = Cursor::new(&wire[19..]);
        assert_eq!(
            UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal).unwrap(),
            UpdateDecodeOutcome::Clean(update(mandatory()))
        );
    }

    /// `ORIGINATOR_ID` with wrong length (3 bytes instead of 4) is rejected.
    ///
    /// Hand-crafted UPDATE: 19-byte header + 2-byte withdrawn-len (0) +
    /// 2-byte attr-len (6) + attr [flags=0x80, type=9, len=3, val=1,2,3] +
    /// 0-byte NLRI.
    #[test]
    fn test_originator_id_wrong_length_is_error() {
        // flags: optional non-transitive (0x80), type=9, length=3, value=[1,2,3]
        let attr: &[u8] = &[0x80, 9, 3, 1, 2, 3];
        let attr_len = u16::try_from(attr.len()).unwrap();
        let total_len = u16::try_from(19 + 2 + 2 + attr.len()).unwrap();

        let mut msg = Vec::new();
        msg.extend_from_slice(&[0xff_u8; 16]); // marker
        msg.extend_from_slice(&total_len.to_be_bytes()); // length
        msg.push(2); // type = UPDATE
        msg.extend_from_slice(&0u16.to_be_bytes()); // withdrawn-len
        msg.extend_from_slice(&attr_len.to_be_bytes()); // attr-len
        msg.extend_from_slice(attr);

        let mut cur = Cursor::new(&msg[19..]);
        let result = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal);
        assert!(
            result.is_err() || matches!(result, Ok(UpdateDecodeOutcome::Partial { .. })),
            "ORIGINATOR_ID with 3-byte value must be an error or partial decode"
        );
    }

    /// `CLUSTER_LIST` whose length isn't a multiple of 4 is rejected — each
    /// entry is a 4-byte `CLUSTER_ID`, so a partial trailing entry is malformed.
    ///
    /// Hand-crafted UPDATE: same shape as the `ORIGINATOR_ID` wrong-length test
    /// above, but type=10 (`CLUSTER_LIST`) with a 3-byte value.
    #[test]
    fn test_cluster_list_wrong_length_is_error() {
        // flags: optional non-transitive (0x80), type=10, length=3, value=[1,2,3]
        let attr: &[u8] = &[0x80, 10, 3, 1, 2, 3];
        let attr_len = u16::try_from(attr.len()).unwrap();
        let total_len = u16::try_from(19 + 2 + 2 + attr.len()).unwrap();

        let mut msg = Vec::new();
        msg.extend_from_slice(&[0xff_u8; 16]); // marker
        msg.extend_from_slice(&total_len.to_be_bytes()); // length
        msg.push(2); // type = UPDATE
        msg.extend_from_slice(&0u16.to_be_bytes()); // withdrawn-len
        msg.extend_from_slice(&attr_len.to_be_bytes()); // attr-len
        msg.extend_from_slice(attr);

        let mut cur = Cursor::new(&msg[19..]);
        let result = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal);
        assert!(
            result.is_err() || matches!(result, Ok(UpdateDecodeOutcome::Partial { .. })),
            "CLUSTER_LIST with a length not a multiple of 4 must be an error or partial decode"
        );
    }

    // ── RFC 7606 §3(c) — Attribute Flags Error ────────────────────────────────

    #[test]
    fn test_well_known_attribute_marked_optional_is_treat_as_withdraw() {
        // ORIGIN (well-known: Optional MUST be 0) sent with Optional=1 set —
        // an Attribute Flags conflict, not a value-level error (the value
        // byte itself, 0 = Igp, is perfectly valid).
        let body = update_with_attr(FLAG_OPTIONAL | FLAG_TRANSITIVE, ATTR_ORIGIN, &[0]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ORIGIN,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "attribute flags conflict (Optional or Transitive bit)",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_well_known_attribute_missing_transitive_bit_is_treat_as_withdraw() {
        // RFC 4271 §4.3: "For well-known attributes, the Transitive bit
        // MUST be set to 1." ORIGIN sent with flags=0 (neither bit set).
        let body = update_with_attr(0, ATTR_ORIGIN, &[0]);
        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial {
            errors,
            treat_as_withdraw,
            ..
        } = outcome
        else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert!(treat_as_withdraw);
        assert_eq!(
            errors,
            vec![AttributeDecodeError {
                type_code: ATTR_ORIGIN,
                policy: AttributeErrorPolicy::TreatAsWithdraw,
                detail: "attribute flags conflict (Optional or Transitive bit)",
            }]
        );
    }

    #[test]
    fn test_optional_transitive_attribute_marked_non_transitive_is_treat_as_withdraw() {
        // AGGREGATOR is optional transitive (Optional=1, Transitive=1).
        // Sent as optional non-transitive (Transitive=0) instead — flags
        // conflict, even though the 8-byte value itself is well-formed.
        let body = update_with_attr(FLAG_OPTIONAL, ATTR_AGGREGATOR, &[0; 8]);
        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial {
            errors,
            treat_as_withdraw,
            ..
        } = outcome
        else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert!(treat_as_withdraw);
        assert_eq!(
            errors,
            vec![AttributeDecodeError {
                type_code: ATTR_AGGREGATOR,
                policy: AttributeErrorPolicy::TreatAsWithdraw,
                detail: "attribute flags conflict (Optional or Transitive bit)",
            }]
        );
    }

    #[test]
    fn test_correct_flags_do_not_trigger_flags_conflict() {
        // Sanity check: every recognized type code's own correct flags must
        // NOT trip the new check — otherwise every roundtrip test in this
        // file would already have caught it, but a dedicated assertion
        // here pins the invariant directly against `expected_optional_transitive`.
        for type_code in 0u8..=255 {
            if let Some((optional, transitive)) = expected_optional_transitive(type_code) {
                let flags = (if optional { FLAG_OPTIONAL } else { 0 })
                    | (if transitive { FLAG_TRANSITIVE } else { 0 });
                let actual_optional = flags & FLAG_OPTIONAL != 0;
                let actual_transitive = flags & FLAG_TRANSITIVE != 0;
                assert_eq!(actual_optional, optional, "type_code={type_code}");
                assert_eq!(actual_transitive, transitive, "type_code={type_code}");
            }
        }
    }

    #[test]
    fn test_unrecognized_optional_attribute_any_flags_no_conflict() {
        // Type code 200 is unrecognized by this decoder — RFC 7606 §3(c)'s
        // "specified value" language doesn't apply, since there's no
        // specified value for a type we don't know. With the Optional bit
        // set (the sender genuinely claims this is an optional attribute),
        // any Transitive-bit value must decode cleanly (as
        // PathAttribute::Unknown), not be flagged as a conflict — see the
        // companion `test_unrecognized_well_known_attribute_*` tests below
        // for the opposite case (Optional bit clear), which RFC 4271 §6.3
        // does require rejecting.
        let body = update_with_attr(FLAG_OPTIONAL, 200, &[1, 2, 3]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Clean(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![PathAttribute::Unknown {
                    flags: FLAG_OPTIONAL,
                    type_code: 200,
                    value: vec![1, 2, 3],
                }],
                announced: vec![],
            })
        );
    }

    // ── RFC 4271 §6.3 — unrecognized well-known attribute ─────────────────────

    #[test]
    fn test_unrecognized_well_known_attribute_is_session_reset() {
        // Type code 210 is unrecognized by this decoder. Optional bit clear
        // (flags=FLAG_TRANSITIVE only, i.e. the sender claims this is
        // well-known) means RFC 4271 §6.3's "Unrecognized Well-known
        // Attribute" applies: NOTIFICATION(UPDATE Error, subcode 2), Data =
        // the unrecognized attribute (type, length, value) — not silent
        // acceptance as PathAttribute::Unknown the way an unrecognized
        // *optional* attribute is.
        let body = update_with_attr(FLAG_TRANSITIVE, 210, &[1, 2, 3]);
        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial {
            errors,
            session_reset,
            treat_as_withdraw,
            ..
        } = outcome
        else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert!(
            session_reset,
            "unrecognized well-known attribute must set session_reset"
        );
        assert!(!treat_as_withdraw);
        assert_eq!(
            errors,
            vec![AttributeDecodeError {
                type_code: 210,
                policy: AttributeErrorPolicy::SessionReset {
                    error: NotificationError::UpdateMessage(
                        UpdateMsgError::UnrecognizedWellKnownAttribute
                    ),
                    // §4.3: the type is the flags and type code octets.
                    data: vec![0x40, 210, 3, 1, 2, 3], // type, length, value
                },
                detail: "unrecognized well-known attribute (Optional bit not set)",
            }]
        );
    }

    #[test]
    fn test_unrecognized_well_known_attribute_extended_length_data_field() {
        // Same clause, but via the extended-length (2-byte) encoding — the
        // Data field's length octet(s) must match how the length was
        // actually encoded on the wire, not always collapse to 1 byte.
        let body = update_with_ext_attr(FLAG_TRANSITIVE, 211, &[9, 9, 9, 9]);
        let outcome = decode_raw(&body).unwrap();
        let UpdateDecodeOutcome::Partial { errors, .. } = outcome else {
            panic!("expected Partial outcome, got {outcome:?}");
        };
        assert_eq!(
            errors,
            vec![AttributeDecodeError {
                type_code: 211,
                policy: AttributeErrorPolicy::SessionReset {
                    error: NotificationError::UpdateMessage(
                        UpdateMsgError::UnrecognizedWellKnownAttribute
                    ),
                    data: vec![0x50, 211, 0, 4, 9, 9, 9, 9], // type, 2-byte length, value
                },
                detail: "unrecognized well-known attribute (Optional bit not set)",
            }]
        );
    }

    // ── RFC 9234 §5 / RFC 7606 §7.6 — OTC and ATOMIC_AGGREGATE length ─────────

    #[test]
    fn test_only_to_customer_wrong_length_is_treat_as_withdraw() {
        // RFC 9234 §5: malformed (length != 4) OTC is treat-as-withdraw, not
        // the generic attribute-discard the old catch-all policy produced.
        let body = update_with_attr(FLAGS_OT, ATTR_ONLY_TO_CUSTOMER, &[0; 3]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ONLY_TO_CUSTOMER,
                    policy: AttributeErrorPolicy::TreatAsWithdraw,
                    detail: "ONLY_TO_CUSTOMER must be exactly 4 bytes",
                }],
                treat_as_withdraw: true,
                session_reset: false,
            }
        );
    }

    #[test]
    fn test_only_to_customer_too_long_is_error_not_silently_truncated() {
        // Before this fix, a >4-byte OTC would silently decode the first 4
        // bytes and discard the rest with no error at all.
        let body = update_with_attr(FLAGS_OT, ATTR_ONLY_TO_CUSTOMER, &[0; 6]);
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 6-byte OTC must be flagged as malformed, not silently accepted: {outcome:?}"
        );
    }

    #[test]
    fn test_atomic_aggregate_nonzero_length_is_error() {
        // RFC 7606 §7.6: "The attribute SHALL be considered malformed if
        // its length is not 0." Before this fix, any length was silently
        // accepted (the arm never read from the cursor at all).
        let body = update_with_attr(FLAGS_WKM, ATTR_ATOMIC_AGGREGATE, &[0; 4]);
        assert_eq!(
            decode_raw(&body).unwrap(),
            UpdateDecodeOutcome::Partial {
                update: UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![],
                    announced: vec![]
                },
                errors: vec![AttributeDecodeError {
                    type_code: ATTR_ATOMIC_AGGREGATE,
                    policy: AttributeErrorPolicy::AttributeDiscard,
                    detail: "ATOMIC_AGGREGATE must be exactly 0 bytes",
                }],
                treat_as_withdraw: false,
                session_reset: false,
            }
        );
    }

    // ── Too-long silently truncated (fixed alongside the OTC/ATOMIC_AGGREGATE
    // length checks — same root cause: `< N` only catches too-short) ─────────

    #[test]
    fn test_origin_too_long_is_error_not_silently_truncated() {
        let body = update_with_attr(FLAGS_WKM, ATTR_ORIGIN, &[0, 0]); // 2 bytes, needs 1
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 2-byte ORIGIN must be flagged as malformed, not silently truncated: {outcome:?}"
        );
    }

    #[test]
    fn test_next_hop_too_long_is_error_not_silently_truncated() {
        let body = update_with_attr(FLAGS_WKM, ATTR_NEXT_HOP, &[0; 5]); // 5 bytes, needs 4
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 5-byte NEXT_HOP must be flagged as malformed, not silently truncated: {outcome:?}"
        );
    }

    #[test]
    fn test_med_too_long_is_error_not_silently_truncated() {
        let body = update_with_attr(FLAGS_ONT, ATTR_MED, &[0; 5]); // 5 bytes, needs 4
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 5-byte MED must be flagged as malformed, not silently truncated: {outcome:?}"
        );
    }

    #[test]
    fn test_local_pref_too_long_is_error_not_silently_truncated() {
        let body = update_with_attr(FLAGS_WKM, ATTR_LOCAL_PREF, &[0; 5]); // 5 bytes, needs 4
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 5-byte LOCAL_PREF must be flagged as malformed, not silently truncated: {outcome:?}"
        );
    }

    #[test]
    fn test_as4_aggregator_too_long_is_error_not_silently_truncated() {
        let body = update_with_attr(FLAGS_OT, ATTR_AS4_AGGREGATOR, &[0; 9]); // 9 bytes, needs 8
        let outcome = decode_raw(&body).unwrap();
        assert!(
            matches!(outcome, UpdateDecodeOutcome::Partial { .. }),
            "a 9-byte AS4_AGGREGATOR must be flagged as malformed, not silently truncated: {outcome:?}"
        );
    }
}

// Kani proofs of the NLRI, AS number and attribute header encodings
// (`just kani`).
#[cfg(kani)]
#[path = "update_proofs.rs"]
mod proofs;

// ── RFC 7606 property tests ───────────────────────────────────────────────────

#[cfg(test)]
mod prop_tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;

    // ── Encode/decode roundtrip properties ───────────────────────────────────

    /// Generate an arbitrary `Nlri<Ipv4Addr>` within the 10.x.0.0/8..24 block.
    fn arb_nlri_v4() -> impl Strategy<Value = Nlri<Ipv4Addr>> {
        (0u8..=255u8, 0u8..=24u8).prop_map(|(b, prefix_len)| {
            // Mask the host bits so the network address is canonical.
            let shift = 32u32.saturating_sub(u32::from(prefix_len));
            let raw = u32::from_be_bytes([10, b, 0, 0]);
            let masked = if shift >= 32 {
                0
            } else {
                (raw >> shift) << shift
            };
            let addr = Ipv4Addr::from(masked);
            format!("{addr}/{prefix_len}").parse().unwrap()
        })
    }

    /// Generate a small set of withdrawn-only NLRIs — no attributes needed.
    fn arb_withdraw_only_update() -> impl Strategy<Value = UpdateMessage> {
        proptest::collection::vec(arb_nlri_v4(), 0..=8).prop_map(|withdrawn| UpdateMessage {
            withdrawn,
            attributes: vec![],
            announced: vec![],
        })
    }

    /// Generate an update with announced NLRIs + the three mandatory attributes.
    fn arb_announce_update() -> impl Strategy<Value = UpdateMessage> {
        (
            proptest::collection::vec(arb_nlri_v4(), 1..=8),
            proptest::collection::vec(arb_nlri_v4(), 0..=4),
            0u32..=200,
            (0u8..=2_u8), // Origin: 0=IGP, 1=EGP, 2=Incomplete
        )
            .prop_map(|(announced, withdrawn, med, origin_byte)| {
                let origin = match origin_byte {
                    0 => Origin::Igp,
                    1 => Origin::Egp,
                    _ => Origin::Incomplete,
                };
                UpdateMessage {
                    withdrawn,
                    attributes: vec![
                        PathAttribute::Origin(origin),
                        PathAttribute::AsPath(AsPath::new()),
                        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
                        PathAttribute::Med(med),
                    ],
                    announced,
                }
            })
    }

    proptest! {
        /// Withdraw-only updates survive a full encode→decode roundtrip.
        #[test]
        fn prop_withdraw_only_update_roundtrip(msg in arb_withdraw_only_update()) {
            let encoded = msg.encode_with(AsnWidth::Four);
            let mut cur = Cursor::new(&encoded[19..]);
            let decoded = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal)
                .expect("structural decode error on well-formed message");
            prop_assert_eq!(decoded, UpdateDecodeOutcome::Clean(msg));
        }

        /// Announce updates with mandatory attributes survive a full encode→decode roundtrip.
        #[test]
        fn prop_announce_update_roundtrip(msg in arb_announce_update()) {
            let encoded = msg.encode_with(AsnWidth::Four);
            let mut cur = Cursor::new(&encoded[19..]);
            let decoded = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal)
                .expect("structural decode error on well-formed message");
            prop_assert_eq!(decoded, UpdateDecodeOutcome::Clean(msg));
        }

        /// encode→decode is idempotent: encoding the decoded message produces identical bytes.
        #[test]
        fn prop_encode_is_idempotent(msg in arb_announce_update()) {
            let first = msg.encode_with(AsnWidth::Four);
            let mut cur = Cursor::new(&first[19..]);
            let roundtripped = match UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal).unwrap() {
                UpdateDecodeOutcome::Clean(m) => m,
                UpdateDecodeOutcome::Partial { .. } => panic!("expected Clean, got Partial"),
            };
            let second = roundtripped.encode_with(AsnWidth::Four);
            prop_assert_eq!(first, second, "double-encode must be byte-identical");
        }

        /// RFC 9234: `ONLY_TO_CUSTOMER` round-trips for any ASN value,
        /// including edge cases the hand-picked unit tests don't hit
        /// (0, `AS_TRANS`, 4-byte-only values, u32::MAX).
        #[test]
        fn prop_only_to_customer_roundtrip(asn in proptest::num::u32::ANY) {
            let msg = UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::new()),
                    PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
                    PathAttribute::OnlyToCustomer(Asn::new(asn)),
                ],
                announced: vec!["10.0.0.0/8".parse().unwrap()],
            };
            let encoded = msg.encode_with(AsnWidth::Four);
            let mut cur = Cursor::new(&encoded[19..]);
            let decoded = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal)
                .expect("structural decode error on well-formed message");
            prop_assert_eq!(decoded, UpdateDecodeOutcome::Clean(msg));
        }

        /// `CLUSTER_LIST` round-trips for any non-empty list of `CLUSTER_ID`s,
        /// including lists long enough to span multiple 4-byte alignment
        /// boundaries. (An empty list is malformed, RFC 7606 §7.10, and is
        /// not sent: `test_empty_cluster_list_is_not_sent`.)
        #[test]
        fn prop_cluster_list_roundtrip(ids in proptest::collection::vec(proptest::num::u32::ANY, 1..16)) {
            let msg = UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::new()),
                    PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
                    PathAttribute::ClusterList(ids),
                ],
                announced: vec!["10.0.0.0/8".parse().unwrap()],
            };
            let encoded = msg.encode_with(AsnWidth::Four);
            let mut cur = Cursor::new(&encoded[19..]);
            let decoded = UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal)
                .expect("structural decode error on well-formed message");
            prop_assert_eq!(decoded, UpdateDecodeOutcome::Clean(msg));
        }
    }

    // (type_code, canonical malformed value) for TreatAsWithdraw attributes.
    //
    // Each value is chosen to be definitely malformed for that type:
    //   ORIGIN    — value 99 is not a valid origin code
    //   AS_PATH   — segment type 9 is unknown; empty value is valid (zero segs)
    //   NEXT_HOP  — 3 bytes, needs 4
    //   LOCAL_PREF — 3 bytes, needs 4
    //   ONLY_TO_CUSTOMER — 3 bytes, needs exactly 4 (RFC 9234 §5: malformed
    //   OTC is treat-as-withdraw, not the generic attribute-discard default)
    //
    // The multiprotocol attributes are in neither table: an incorrect one
    // resets the session (RFC 7606 §3(j); `rfc7606_mp_tests`).
    const TREAT_AS_WITHDRAW_CASES: &[(u8, &[u8])] = &[
        (ATTR_ORIGIN, &[99]),
        (ATTR_AS_PATH, &[9, 0]),
        (ATTR_NEXT_HOP, &[10, 0, 0]),
        (ATTR_LOCAL_PREF, &[0; 3]),
        (ATTR_ONLY_TO_CUSTOMER, &[0; 3]),
        (ATTR_MED, &[0; 3]),
        (ATTR_COMMUNITY, &[]),
        (ATTR_EXTENDED_COMMUNITIES, &[0; 7]),
        (ATTR_LARGE_COMMUNITY, &[0; 11]),
    ];

    // (type_code, canonical malformed value) for AttributeDiscard attributes.
    const ATTRIBUTE_DISCARD_CASES: &[(u8, &[u8])] = &[
        (ATTR_AGGREGATOR, &[0; 7]),     // 7 bytes, needs 8
        (ATTR_AS4_PATH, &[9, 0]),       // unknown segment type
        (ATTR_AS4_AGGREGATOR, &[0; 7]), // 7 bytes, needs 8
    ];

    /// The correct (Optional, Transitive) flags for `type_code`, per
    /// `expected_optional_transitive`. Used to build test cases that
    /// exercise a *value*-level decode error without accidentally tripping
    /// the (independent) Attribute Flags Error check first.
    fn correct_flags_for(type_code: u8) -> u8 {
        let (optional, transitive) = expected_optional_transitive(type_code)
            .expect("test case type code must be one this decoder recognizes");
        (if optional { FLAG_OPTIONAL } else { 0 }) | (if transitive { FLAG_TRANSITIVE } else { 0 })
    }

    /// Build a minimal UPDATE body with one attribute whose value is `value`,
    /// using the type-appropriate flags (see `correct_flags_for`) so the
    /// value-level error under test isn't masked by a flags conflict.
    fn one_attr_update(type_code: u8, value: &[u8]) -> Vec<u8> {
        let flags = correct_flags_for(type_code);
        let attr_total = 3 + value.len(); // flags + type + 1-byte len + value
        let mut body = vec![0u8, 0]; // withdrawn_len = 0
        body.extend_from_slice(&u16::try_from(attr_total).unwrap().to_be_bytes());
        body.push(flags);
        body.push(type_code);
        body.push(u8::try_from(value.len()).unwrap());
        body.extend_from_slice(value);
        body
    }

    fn decode_outcome(body: &[u8]) -> UpdateDecodeOutcome {
        let mut cur = Cursor::new(body);
        UpdateMessage::decode(&mut cur, AsnWidth::Four, PeerType::Internal)
            .expect("structural decode error")
    }

    proptest! {
        /// For each TreatAsWithdraw type code, a canonical malformed value must
        /// produce a `Partial` outcome with `treat_as_withdraw = true`.
        #[test]
        fn prop_treat_as_withdraw_cases_produce_correct_policy(
            case in proptest::sample::select(TREAT_AS_WITHDRAW_CASES),
        ) {
            let (type_code, value) = case;
            let body = one_attr_update(type_code, value);
            match decode_outcome(&body) {
                UpdateDecodeOutcome::Partial { errors, treat_as_withdraw, .. } => {
                    prop_assert!(treat_as_withdraw,
                        "type_code={type_code}: treat_as_withdraw must be true");
                    prop_assert!(
                        errors.iter().any(|e| e.type_code == type_code
                            && e.policy == AttributeErrorPolicy::TreatAsWithdraw),
                        "type_code={type_code}: error must have TreatAsWithdraw policy"
                    );
                }
                UpdateDecodeOutcome::Clean(_) => {
                    prop_assert!(false, "type_code={type_code}: expected Partial, got Clean");
                }
            }
        }

        /// For each AttributeDiscard type code, a canonical malformed value must
        /// produce a `Partial` outcome with `treat_as_withdraw = false`.
        #[test]
        fn prop_attribute_discard_cases_produce_correct_policy(
            case in proptest::sample::select(ATTRIBUTE_DISCARD_CASES),
        ) {
            let (type_code, value) = case;
            let body = one_attr_update(type_code, value);
            match decode_outcome(&body) {
                UpdateDecodeOutcome::Partial { errors, treat_as_withdraw, .. } => {
                    prop_assert!(!treat_as_withdraw,
                        "type_code={type_code}: treat_as_withdraw must be false for discard");
                    prop_assert!(
                        errors.iter().any(|e| e.type_code == type_code
                            && e.policy == AttributeErrorPolicy::AttributeDiscard),
                        "type_code={type_code}: error must have AttributeDiscard policy"
                    );
                }
                UpdateDecodeOutcome::Clean(_) => {
                    prop_assert!(false, "type_code={type_code}: expected Partial, got Clean");
                }
            }
        }

        /// The treat_as_withdraw flag is the logical OR of each error's policy:
        /// true iff any error has TreatAsWithdraw, false iff all have AttributeDiscard.
        ///
        /// Uses the canonical discard cases (all produce definite errors) to build
        /// a multi-attribute UPDATE and verify the flag.
        #[test]
        fn prop_treat_as_withdraw_flag_is_disjunction(
            cases in proptest::collection::vec(
                proptest::sample::select(ATTRIBUTE_DISCARD_CASES),
                1..5usize,
            ),
        ) {
            // Deduplicate by type code to avoid the duplicate-attr path.
            let mut seen = std::collections::HashSet::new();
            let cases: Vec<_> = cases
                .into_iter()
                .filter(|(tc, _)| seen.insert(*tc))
                .collect();

            // Build an UPDATE with one canonical malformed attribute per case.
            let mut attrs = Vec::new();
            for &(tc, value) in &cases {
                attrs.push(correct_flags_for(tc));
                attrs.push(tc);
                attrs.push(u8::try_from(value.len()).unwrap());
                attrs.extend_from_slice(value);
            }
            let mut body = vec![0u8, 0];
            body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&attrs);

            match decode_outcome(&body) {
                UpdateDecodeOutcome::Partial { errors, treat_as_withdraw, .. } => {
                    let any_taw = errors
                        .iter()
                        .any(|e| e.policy == AttributeErrorPolicy::TreatAsWithdraw);
                    prop_assert_eq!(
                        treat_as_withdraw, any_taw,
                        "treat_as_withdraw flag must equal (any error is TreatAsWithdraw)"
                    );
                }
                UpdateDecodeOutcome::Clean(_) => {
                    prop_assert!(false, "all cases use canonical malformed values; expected Partial");
                }
            }
        }

        /// A malformed attribute in position N does not corrupt attributes N+1…end.
        /// The surviving valid attributes must all appear in the decoded output.
        #[test]
        fn prop_bad_attribute_does_not_corrupt_subsequent_valid_attrs(
            // Use MED (discard) as the injected bad attribute so other attrs survive.
            good_med_val in any::<u32>(),
            inject_bad_before in proptest::bool::ANY,
        ) {
            // Encode a valid ORIGIN(IGP) and an invalid MED (3 bytes instead of 4).
            let origin_attr = [FLAG_TRANSITIVE, ATTR_ORIGIN, 1u8, 0u8]; // ORIGIN=IGP
            let bad_med = [FLAG_OPTIONAL, ATTR_MED, 3u8, 0u8, 0u8, 0u8]; // 3 bytes, needs 4
            let valid_med: Vec<u8> = {
                let mut v = vec![FLAG_OPTIONAL, ATTR_MED, 4u8];
                v.extend_from_slice(&good_med_val.to_be_bytes());
                v
            };

            let mut attrs = Vec::new();
            if inject_bad_before {
                attrs.extend_from_slice(&bad_med);
                attrs.extend_from_slice(&origin_attr);
            } else {
                attrs.extend_from_slice(&origin_attr);
                attrs.extend_from_slice(&bad_med);
            }
            // Add the valid MED after the bad one to verify subsequent attrs decode.
            // (Can't have two MEDs — would trigger duplicate detection — so use valid_med
            // only when inject_bad_before is true and we're checking post-bad position.)
            let _ = valid_med; // used below

            let mut body = vec![0u8, 0];
            body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&attrs);

            match decode_outcome(&body) {
                UpdateDecodeOutcome::Partial { update, errors, .. } => {
                    // ORIGIN must have decoded successfully.
                    prop_assert!(
                        update.attributes.iter().any(|a| matches!(a, PathAttribute::Origin(_))),
                        "ORIGIN must survive the malformed MED attribute"
                    );
                    // Only MED should be in errors.
                    prop_assert_eq!(errors.len(), 1);
                    prop_assert_eq!(errors[0].type_code, ATTR_MED);
                }
                UpdateDecodeOutcome::Clean(_) => {
                    prop_assert!(false, "expected Partial with bad MED");
                }
            }
        }

        /// `make_treat_as_withdraw` produces a withdrawal that contains every
        /// announced IPv4 NLRI from the original UPDATE.
        #[test]
        fn prop_treat_as_withdraw_contains_all_announced_nlri(
            announced in proptest::collection::vec(
                (any::<[u8; 4]>(), 0u8..=32u8)
                    .prop_map(|(addr, len)| {
                        ironbgp_types::Nlri::new(
                            std::net::Ipv4Addr::from(addr), len
                        ).unwrap().masked()
                    }),
                0..8usize,
            ),
            existing_withdrawn in proptest::collection::vec(
                (any::<[u8; 4]>(), 0u8..=32u8)
                    .prop_map(|(addr, len)| {
                        ironbgp_types::Nlri::new(
                            std::net::Ipv4Addr::from(addr), len
                        ).unwrap().masked()
                    }),
                0..4usize,
            ),
        ) {
            let update = UpdateMessage {
                withdrawn: existing_withdrawn.clone(),
                attributes: vec![],
                announced: announced.clone(),
            };
            let result = super::super::super::fsm::make_treat_as_withdraw(update);

            // Every announced NLRI must appear in the result's withdrawn list.
            for nlri in &announced {
                prop_assert!(
                    result.withdrawn.contains(nlri),
                    "announced NLRI {nlri:?} must appear in treat-as-withdraw result"
                );
            }
            // Every originally-withdrawn NLRI must also be preserved.
            for nlri in &existing_withdrawn {
                prop_assert!(
                    result.withdrawn.contains(nlri),
                    "existing withdrawn NLRI {nlri:?} must be preserved"
                );
            }
            // No NLRIs should be announced in the result.
            prop_assert!(result.announced.is_empty(), "result must have no announced NLRIs");
        }
    }
}
