//! The originated-route store: the durable copy of the routes this speaker
//! originates, which `[daemon] forwarding_state_after_crash` relies on
//! (ADR-073).
//!
//! **What it is for.** RFC 4724 §4.1: "When the Restarting Speaker restarts,
//! it MUST retain, if possible, the forwarding state for the BGP routes in the
//! Loc-RIB and MUST mark them as stale", and "the "Forwarding State" bit ...
//! can be set only if the forwarding state has indeed been preserved". This
//! speaker installs nothing (`fib_install = false`); the forwarding state of
//! the routes it originated is the set of routes the receiving router forwards
//! along. This file is that set, kept durably, so that a start after a crash
//! still holds it, marked stale, before any session opens. Only a start that
//! read the whole file intact, and confirmed (below), sets the F bit.
//!
//! **What it is not.** The routes are not originated again from it, and no
//! peer is sent them: "prior to route selection, the speaker has no routes to
//! advertise to its peers" (§4.1). The controller's replay is this speaker's
//! route selection; at `CompleteReplay` the stale part is dropped ("any
//! previously marked stale information MUST be removed", §4.1), as the router
//! drops the routes still stale at our End-of-RIB (§4.2).
//!
//! **The rules:**
//!
//! - Every accepted change is written and flushed (`Journal::persist`) under
//!   the [`Journal`], held from before the change is written until after it
//!   is applied, so the file's order is the order changes were applied in. An
//!   origination is written **before** it is applied, a withdrawal **after**.
//!   So the file holds every route a peer could have been sent, and possibly
//!   changes that were requested and never applied (cut off by a stop or a
//!   caller that went away). A superset of what was advertised keeps the claim
//!   true.
//! - A batch takes the journal for one hold of the state lock at a time, and
//!   writes only what that hold applies (`grpc_batch::apply_journalled`), so
//!   a single change waits for one hold of a batch, not for the batch
//!   (ADR-064). [`journal_for_single`](OriginatedStore::journal_for_single)
//!   counts the batch holds a single change waited through.
//! - A start that reads the file intact appends a [`Kind::Mark`]: everything
//!   before the last mark is the previous processes' state, stale.
//! - A file that is missing, damaged, unreadable or not a regular file gives
//!   F = 0. A damaged one is moved aside to `<path>.corrupt` and a new one is
//!   started; one that cannot be read is made unbelievable (below).
//! - **A file is believed only once it covers what a peer may hold** (#501).
//!   A file begun by a start that did not believe its predecessor holds none
//!   of the predecessor's routes, which a peer may still retain from it. Its
//!   header says *unconfirmed* until every configured peer has had a session
//!   with this process whose first OPEN cleared F, so that the peer removed
//!   what it retained (RFC 4724 §4.2); then
//!   [`confirm`](OriginatedStore::confirm) rewrites it as *confirmed*. A start
//!   that reads an unconfirmed file whole gives F = 0, as for a missing one,
//!   and keeps it unconfirmed.
//! - A write that fails (a full disk, say) does not stop the change: blocks
//!   matter more than the claim. The file can no longer prove anything, so it
//!   is **invalidated** (removed, or failing that truncated to nothing, which
//!   no start believes) and the store is off until the next start, which then
//!   has F = 0.
//! - A start with the setting off invalidates any file at the path, so that a
//!   later start with it on does not believe routes this one never recorded.
//! - The file is compacted by writing a new one beside it and renaming it over
//!   the old ([`compact`](OriginatedStore::compact)): a crash leaves the old
//!   one, whole. A crash in an append leaves a torn last record, which was
//!   never flushed and so never applied; the next start cuts it off.
//!
//! **The format.** A 15-byte header, [`MAGIC`] (14 bytes) and a belief byte
//! (0 unconfirmed, 1 confirmed; anything else is damage), then records:
//!
//! ```text
//! kind u8 | family u8 | prefix length u8 | address (4 or 16 bytes, none for a mark)
//!         | payload length u32 LE | payload | CRC-32 (IEEE) u32 LE of everything before it
//! ```
//!
//! An origination's payload is the route as `ListOriginatedRoutes` returns it
//! (`ironbgp.v1.Route`, protobuf). A withdrawal and a mark have none.

use std::{
    fs,
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use ironbgp_types::Nlri;
use tokio::sync::{Mutex, MutexGuard};

use crate::owner_only_file::{Disk, OsDisk, OwnerOnlyFile, parent_dir};

/// The first bytes of every store file, version 2. Version 1 had no belief
/// byte; none was ever deployed, and a version 1 file is damage.
pub(crate) const MAGIC: &[u8; 14] = b"IRONBGP-ORIG\x00\x02";

/// Where the belief byte is: right after [`MAGIC`].
const BELIEF_AT: usize = MAGIC.len();

/// The header's length, and where the first record starts.
pub(crate) const HEADER_LEN: usize = BELIEF_AT + 1;

/// The belief byte of a file a peer may still hold more than (#501).
const UNCONFIRMED: u8 = 0;
/// The belief byte of a file that covers what any peer may hold.
const CONFIRMED: u8 = 1;

/// A whole header.
pub(crate) fn header(confirmed: bool) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    header[MAGIC.len()] = if confirmed { CONFIRMED } else { UNCONFIRMED };
    header
}

/// The largest payload a record may claim: anything larger is damage, not a
/// route. A route's encoding is bounded by the request it came in, which is
/// at most `grpc::MAX_REQUEST_BYTES` (4 MiB); this is twice that.
const MAX_PAYLOAD: u32 = 8 << 20;

/// Compaction is due once the records appended since the last one exceed
/// both this and the size the last one left.
const COMPACT_FLOOR: u64 = 64 << 20;

/// Where the store for the configuration file at `config` is kept by default.
pub(crate) fn beside_config(config: &Path) -> PathBuf {
    let mut path = std::ffi::OsString::from(config);
    path.push(".originated");
    path.into()
}

/// Where a compaction writes the new file before renaming it over `path`.
fn compacting_path(path: &Path) -> PathBuf {
    let mut temp = std::ffi::OsString::from(path);
    temp.push(".compacting");
    temp.into()
}

/// Where a damaged store is moved, for inspection.
pub(crate) fn corrupt_path(path: &Path) -> PathBuf {
    let mut aside = std::ffi::OsString::from(path);
    aside.push(".corrupt");
    aside.into()
}

/// The store as a start sets it up, carried in the configuration.
#[derive(Default)]
pub(crate) struct Setup {
    /// Where it is: `[daemon] originated_route_store`, or beside the
    /// configuration file. `None` only where no file path is known (tests).
    pub(crate) path: Option<PathBuf>,
    /// This start read the store intact before any session: the first OPEN
    /// to each peer may claim preserved forwarding state.
    pub(crate) preserved: bool,
    /// The store this process keeps, if any.
    pub(crate) store: Option<OriginatedStore>,
}

/// A record's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Originate = 1,
    Withdraw = 2,
    /// A start that read the file intact: what precedes it is stale.
    Mark = 3,
}

impl Kind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Originate),
            2 => Some(Self::Withdraw),
            3 => Some(Self::Mark),
            _ => None,
        }
    }
}

/// A prefix as the store keys it: family, length, address bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    family: u8,
    len: u8,
    addr: [u8; 16],
}

impl Key {
    pub(crate) fn v4(nlri: Nlri<Ipv4Addr>) -> Self {
        let nlri = nlri.masked();
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&nlri.prefix().ip().octets());
        Self {
            family: 4,
            len: nlri.prefix_len(),
            addr,
        }
    }

    pub(crate) fn v6(nlri: Nlri<Ipv6Addr>) -> Self {
        let nlri = nlri.masked();
        Self {
            family: 6,
            len: nlri.prefix_len(),
            addr: nlri.prefix().ip().octets(),
        }
    }

    fn addr_len(family: u8) -> Option<usize> {
        match family {
            4 => Some(4),
            6 => Some(16),
            _ => None,
        }
    }

    /// A key read from a file: a known family, a length the family allows,
    /// and no host bits, as only a masked prefix is ever written.
    fn checked(family: u8, len: u8, bytes: &[u8]) -> Option<Self> {
        let mut addr = [0; 16];
        match family {
            4 if len <= 32 => {
                let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                let nlri = Nlri::new(ip, len).ok()?;
                (nlri.masked() == nlri).then_some(())?;
                addr[..4].copy_from_slice(bytes);
            }
            6 if len <= 128 => {
                let mut octets = [0; 16];
                octets.copy_from_slice(bytes);
                let nlri = Nlri::new(Ipv6Addr::from(octets), len).ok()?;
                (nlri.masked() == nlri).then_some(())?;
                addr = octets;
            }
            _ => return None,
        }
        Some(Self { family, len, addr })
    }
}

/// Changes to write, encoded, in the order they will be applied.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Changes(Vec<u8>);

impl Changes {
    pub(crate) fn originate(&mut self, key: Key, payload: &[u8]) {
        record(&mut self.0, Kind::Originate, Some(key), payload);
    }

    pub(crate) fn withdraw(&mut self, key: Key) {
        record(&mut self.0, Kind::Withdraw, Some(key), &[]);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Bytes encoded so far: where the next record will start.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// A copy of the records in `bytes`, which must start and end on record
    /// boundaries taken from [`len`](Self::len).
    pub(crate) fn part(&self, bytes: std::ops::Range<usize>) -> Self {
        Self(self.0[bytes].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

fn record(out: &mut Vec<u8>, kind: Kind, key: Option<Key>, payload: &[u8]) {
    let start = out.len();
    out.push(kind as u8);
    match key {
        Some(key) => {
            out.push(key.family);
            out.push(key.len);
            let n = Key::addr_len(key.family).unwrap_or(0);
            out.extend_from_slice(&key.addr[..n]);
        }
        None => out.extend_from_slice(&[0, 0]),
    }
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    let crc = crc32fast::hash(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

/// One record read from a file.
struct Read<'a> {
    kind: Kind,
    key: Option<Key>,
    /// Where the record starts.
    at: u64,
    /// The whole record, checksum included.
    bytes: &'a [u8],
}

/// Why a file is not believed.
#[derive(Debug)]
pub(crate) enum Damage {
    /// Shorter than the header, or another header.
    Header,
    /// A record that is complete but wrong: its checksum, kind, key, length
    /// or payload. `at` is its offset.
    Record { at: u64, why: &'static str },
}

impl std::fmt::Display for Damage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header => write!(f, "not an originated-route store (bad or missing header)"),
            Self::Record { at, why } => write!(f, "damaged record at byte {at}: {why}"),
        }
    }
}

/// What a whole read of a file found.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Contents {
    /// The header says confirmed: the file covers what any peer may hold.
    pub(crate) confirmed: bool,
    pub(crate) originations: u64,
    pub(crate) withdrawals: u64,
    pub(crate) marks: u64,
    /// Where the last whole record ends. A torn record after it is cut off.
    pub(crate) end: u64,
    /// The file was longer than `end`: an append the crash cut short.
    pub(crate) torn: bool,
}

/// Reads every record from `reader`, checking each (an origination's payload
/// must decode as a route), and calls `each` with it.
fn scan(
    reader: &mut impl io::Read,
    mut each: impl FnMut(&Read),
) -> io::Result<Result<Contents, Damage>> {
    let mut reader = io::BufReader::with_capacity(1 << 20, reader);
    let mut header = [0; HEADER_LEN];
    if read_full(&mut reader, &mut header)? != header.len() || &header[..MAGIC.len()] != MAGIC {
        return Ok(Err(Damage::Header));
    }
    let confirmed = match header[MAGIC.len()] {
        CONFIRMED => true,
        UNCONFIRMED => false,
        _ => return Ok(Err(Damage::Header)),
    };
    let mut contents = Contents {
        confirmed,
        end: HEADER_LEN as u64,
        ..Contents::default()
    };
    let mut buf = Vec::new();
    loop {
        let at = contents.end;
        buf.clear();
        // kind, family, length
        let mut head = [0; 3];
        match read_full(&mut reader, &mut head)? {
            0 => return Ok(Ok(contents)),
            3 => {}
            _ => return Ok(Ok(torn(contents))),
        }
        buf.extend_from_slice(&head);
        let Some(kind) = Kind::from_byte(head[0]) else {
            return Ok(Err(Damage::Record {
                at,
                why: "unknown kind",
            }));
        };
        let addr_len = match kind {
            Kind::Mark if head[1] == 0 && head[2] == 0 => 0,
            Kind::Mark => {
                return Ok(Err(Damage::Record {
                    at,
                    why: "a mark with a prefix",
                }));
            }
            _ => match Key::addr_len(head[1]) {
                Some(n) => n,
                None => {
                    return Ok(Err(Damage::Record {
                        at,
                        why: "unknown address family",
                    }));
                }
            },
        };
        let mut rest = vec![0; addr_len + 4];
        if read_full(&mut reader, &mut rest)? != rest.len() {
            return Ok(Ok(torn(contents)));
        }
        buf.extend_from_slice(&rest);
        let payload_len = u32::from_le_bytes(rest[addr_len..].try_into().unwrap_or([0; 4]));
        if payload_len > MAX_PAYLOAD {
            return Ok(Err(Damage::Record {
                at,
                why: "payload length out of range",
            }));
        }
        let mut payload_and_crc = vec![0; payload_len as usize + 4];
        if read_full(&mut reader, &mut payload_and_crc)? != payload_and_crc.len() {
            return Ok(Ok(torn(contents)));
        }
        let (payload, crc) = payload_and_crc.split_at(payload_len as usize);
        buf.extend_from_slice(payload);
        if crc32fast::hash(&buf).to_le_bytes() != crc {
            return Ok(Err(Damage::Record {
                at,
                why: "checksum mismatch",
            }));
        }
        let key = if kind == Kind::Mark {
            None
        } else {
            match Key::checked(head[1], head[2], &rest[..addr_len]) {
                Some(key) => Some(key),
                None => {
                    return Ok(Err(Damage::Record {
                        at,
                        why: "prefix length out of range or host bits set",
                    }));
                }
            }
        };
        match kind {
            Kind::Originate => {
                if <crate::proto::Route as prost::Message>::decode(payload).is_err() {
                    return Ok(Err(Damage::Record {
                        at,
                        why: "payload is not a route",
                    }));
                }
                contents.originations += 1;
            }
            Kind::Withdraw if payload_len != 0 => {
                return Ok(Err(Damage::Record {
                    at,
                    why: "a withdrawal with a payload",
                }));
            }
            Kind::Withdraw => contents.withdrawals += 1,
            Kind::Mark if payload_len != 0 => {
                return Ok(Err(Damage::Record {
                    at,
                    why: "a mark with a payload",
                }));
            }
            Kind::Mark => contents.marks += 1,
        }
        buf.extend_from_slice(crc);
        each(&Read {
            kind,
            key,
            at,
            bytes: &buf,
        });
        contents.end = at + buf.len() as u64;
    }
}

fn torn(contents: Contents) -> Contents {
    Contents {
        torn: true,
        ..contents
    }
}

/// Reads until `buf` is full or the input ends; the number read.
fn read_full(reader: &mut impl io::Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut read = 0;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(read)
}

/// What a start found at the store's path. Only [`Opened::Intact`] lets the
/// first OPEN to each peer set the F bit.
#[derive(Debug)]
pub(crate) enum Opened {
    /// Read whole and intact, and confirmed: the previous processes' state
    /// is kept, stale.
    Intact(Contents),
    /// Read whole and intact, but begun by a start that did not believe its
    /// predecessor, and never confirmed: a peer may still hold routes it
    /// does not (#501). Kept, stale, and still unconfirmed.
    Unconfirmed(Contents),
    /// Nothing there: a first start, or the file was lost. A new one was
    /// started.
    Missing,
    /// Damaged: moved aside to `aside` (if that worked), and a new one
    /// started.
    Corrupt {
        damage: Damage,
        aside: Result<PathBuf, io::Error>,
    },
    /// Could not be read, or is not a regular file (a symlink is never
    /// followed). `invalidated` says whether it was made unbelievable.
    Unusable {
        error: io::Error,
        invalidated: Invalidation,
    },
}

impl Opened {
    /// Whether this start may claim preserved forwarding state.
    pub(crate) fn preserved(&self) -> bool {
        matches!(self, Self::Intact(_))
    }
}

/// How a store that can no longer be believed was dealt with.
#[derive(Debug)]
pub(crate) enum Invalidation {
    /// Nothing was there.
    Absent,
    /// Removed, and the removal flushed.
    Removed,
    /// Could not be removed; emptied instead, which no start believes.
    Truncated(io::Error),
    /// Neither: a later start could still believe it.
    Failed(io::Error, io::Error),
}

impl Invalidation {
    /// A later start will not believe what was there.
    pub(crate) fn succeeded(&self) -> bool {
        !matches!(self, Self::Failed(..))
    }
}

impl std::fmt::Display for Invalidation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => write!(f, "nothing there"),
            Self::Removed => write!(f, "removed"),
            Self::Truncated(e) => write!(f, "could not be removed ({e}), so it was emptied"),
            Self::Failed(remove, truncate) => write!(
                f,
                "NOT invalidated (remove: {remove}; truncate: {truncate}): a later start with \
                 forwarding_state_after_crash could believe it"
            ),
        }
    }
}

/// Makes whatever is at `path` unbelievable. A regular file is first
/// truncated to nothing and flushed (a file without the header is damaged,
/// and gives F = 0), so that a name a power loss brings back holds nothing;
/// then the name is removed and the directory flushed. Either step suffices.
/// A symlink or another non-file is never followed: only its name is removed.
pub(crate) fn invalidate(path: &Path) -> Invalidation {
    invalidate_on(path, &OsDisk)
}

fn invalidate_on(path: &Path, disk: &dyn Disk) -> Invalidation {
    let _ = fs::remove_file(compacting_path(path));
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Invalidation::Absent,
        _ => {}
    }
    let emptied = open_regular(path, true).and_then(|file| {
        file.set_len(0)?;
        file.sync_all()
    });
    let removed = match fs::remove_file(path) {
        Ok(()) => disk.sync_dir(parent_dir(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    match (removed, emptied) {
        (Ok(()), _) => Invalidation::Removed,
        (Err(remove), Ok(())) => Invalidation::Truncated(remove),
        (Err(remove), Err(truncate)) => Invalidation::Failed(remove, truncate),
    }
}

/// Opens `path` without following a symlink, only if it is a regular file.
fn open_regular(path: &Path, write: bool) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    if write {
        options.write(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("is not a regular file"));
    }
    Ok(file)
}

/// The open file and what is known about it.
#[allow(clippy::struct_excessive_bools)] // independent facts about one file
struct Writer {
    file: fs::File,
    /// Bytes in the file, every one of them flushed.
    len: u64,
    /// What the last compaction (or the start) left.
    compacted: u64,
    /// The file holds stale records (before a mark) that `CompleteReplay`
    /// has yet to drop.
    stale: bool,
    compacting: bool,
    /// `CompleteReplay` came during a compaction that keeps the stale part.
    drop_owed: bool,
    /// The header says confirmed (#501).
    confirmed: bool,
}

/// Where the writer is. A write runs on a blocking thread that owns the
/// writer until it finishes, whether or not the request that started it is
/// still waiting: a cancelled request leaves [`Slot::Busy`], and whoever
/// takes the lock next waits for that write and takes the writer back (or,
/// if it failed, fails the store). So no change is skipped unrecorded, and
/// the file's order stays the order the lock was taken in.
enum Slot {
    Ready(Writer),
    Busy(tokio::task::JoinHandle<io::Result<Writer>>),
    /// A write failed: the file was invalidated, and the store is off until
    /// the next start.
    Off,
}

/// What a failed write leaves.
#[derive(Debug)]
pub(crate) struct Failed {
    pub(crate) error: io::Error,
    pub(crate) invalidated: Invalidation,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; the store was {}", self.error, self.invalidated)
    }
}

pub(crate) type OnFailure = Arc<dyn Fn(&Failed) + Send + Sync>;

/// The store of a running daemon. Clones share one file and one lock.
#[derive(Clone)]
pub(crate) struct OriginatedStore {
    path: Arc<PathBuf>,
    writer: Arc<Mutex<Slot>>,
    disk: Arc<dyn Disk>,
    on_failure: OnFailure,
    /// Each batch under way: the holds of the state lock it has finished under
    /// the journal ([`BatchTurns`]). A single change reads every one when it
    /// joins the journal's queue, and again when it is granted the journal.
    batches: Arc<std::sync::Mutex<Vec<std::sync::Weak<AtomicU64>>>>,
    /// Test only: what each [`journal_for_single`](Self::journal_for_single)
    /// waited, in the order granted.
    #[cfg(test)]
    pub(crate) single_waits: Arc<std::sync::Mutex<Vec<Waited>>>,
}

/// What a single change waited for the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waited {
    /// The most holds of the state lock that any one batch finished under the
    /// journal after the change joined the journal's queue and before it was
    /// granted. The journal is first in, first out and a batch holds it for
    /// one hold at a time, so at most 1 (ADR-064), however many batches are
    /// under way: each batch whose turn was ahead of the change in the queue
    /// takes one turn before it. A batch begun after the change queued is
    /// behind it.
    pub(crate) batch_holds: u64,
    /// From asking for the journal to holding it.
    pub(crate) time: Duration,
    /// Test only: the change's place in the traced locks' one order of
    /// events (`lock_timing::trace::sequence`) once it was in the journal's
    /// queue (`None` if it got the journal at once), and once it held it. A
    /// test counts the batch holds between them from the state lock's trace,
    /// without relying on [`batch_holds`](Self::batch_holds).
    #[cfg(test)]
    pub(crate) queued: Option<u64>,
    #[cfg(test)]
    pub(crate) granted: u64,
}

/// The right to write the next changes, held from before they are written
/// until after they are applied, so that the file's order is the RIB's.
pub(crate) struct Journal<'a> {
    store: &'a OriginatedStore,
    writer: MutexGuard<'a, Slot>,
}

impl OriginatedStore {
    /// Opens the store at `path` for a start with the setting on, before any
    /// session exists. Blocking.
    ///
    /// The returned store is `None` only when no file could be started at
    /// all; the daemon then runs without one, and the next start has F = 0.
    pub(crate) fn open(path: &Path, on_failure: OnFailure) -> (Option<Self>, Opened) {
        Self::open_on(path, Arc::new(OsDisk), on_failure)
    }

    pub(crate) fn open_on(
        path: &Path,
        disk: Arc<dyn Disk>,
        on_failure: OnFailure,
    ) -> (Option<Self>, Opened) {
        // A compaction a crash interrupted: the file itself is whole.
        let _ = fs::remove_file(compacting_path(path));
        let opened = match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Opened::Missing,
            Err(error) => Opened::Unusable {
                error,
                invalidated: invalidate_on(path, &*disk),
            },
            Ok(meta) if !meta.file_type().is_file() => Opened::Unusable {
                error: io::Error::other(format!(
                    "is {}, not a regular file",
                    if meta.file_type().is_symlink() {
                        "a symlink"
                    } else {
                        "not a regular file"
                    }
                )),
                // Removing the name never follows it.
                invalidated: invalidate_on(path, &*disk),
            },
            Ok(_) => match read_and_trim(path) {
                Ok(Ok(contents)) if contents.confirmed => Opened::Intact(contents),
                Ok(Ok(contents)) => Opened::Unconfirmed(contents),
                Ok(Err(damage)) => Opened::Corrupt {
                    damage,
                    aside: set_aside(path, &*disk),
                },
                Err(error) => Opened::Unusable {
                    error,
                    invalidated: invalidate_on(path, &*disk),
                },
            },
        };
        let writer = match &opened {
            Opened::Intact(contents) | Opened::Unconfirmed(contents) => {
                continue_file(path, contents)
            }
            Opened::Missing | Opened::Corrupt { .. } => start_file(path, &disk),
            Opened::Unusable { invalidated, .. } if invalidated.succeeded() => {
                start_file(path, &disk)
            }
            Opened::Unusable { .. } => Err(io::Error::other("the old file is still there")),
        };
        let writer = match writer {
            Ok(writer) => Some(writer),
            Err(e) => {
                // A file this process will not keep up to date must not be
                // believed by the next start: the one it read, or one it
                // began (a new file's header can be written and flushed
                // before the step that failed).
                let invalidated = invalidate_on(path, &*disk);
                tracing::error!(
                    path = %path.display(),
                    error = %e,
                    %invalidated,
                    "the originated-route store cannot be written: this process keeps no \
                     durable copy of its originated routes, and the next start clears the \
                     Forwarding State bit"
                );
                None
            }
        };
        let store = writer.map(|writer| Self {
            path: Arc::new(path.to_owned()),
            writer: Arc::new(Mutex::new(Slot::Ready(writer))),
            disk,
            on_failure,
            batches: Arc::default(),
            #[cfg(test)]
            single_waits: Arc::default(),
        });
        (store, opened)
    }

    /// Waits for the right to write. Hold it until the changes are applied.
    pub(crate) async fn journal(&self) -> Journal<'_> {
        Journal {
            store: self,
            writer: self.writer.lock().await,
        }
    }

    /// [`journal`](Self::journal), for a single change: also what it waited
    /// for. The batch holds are counted from when the request is in the
    /// mutex's queue (its first poll found the mutex taken, which queues it),
    /// so a thread descheduled before it asked cannot add holds it did not
    /// wait for.
    pub(crate) async fn journal_for_single(&self) -> (Journal<'_>, Waited) {
        use std::future::Future as _;
        use std::task::Poll;
        let asked = Instant::now();
        let mut lock = std::pin::pin!(self.writer.lock());
        let first = std::future::poll_fn(|cx| Poll::Ready(lock.as_mut().poll(cx))).await;
        #[cfg(test)]
        let mut queued_at = None;
        let (writer, batch_holds) = match first {
            Poll::Ready(writer) => (writer, 0),
            Poll::Pending => {
                #[cfg(test)]
                {
                    queued_at = Some(crate::lock_timing::trace::sequence());
                }
                let queued: Vec<(Arc<AtomicU64>, u64)> = self
                    .batches
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .filter_map(std::sync::Weak::upgrade)
                    .map(|turns| {
                        let at = turns.load(Ordering::SeqCst);
                        (turns, at)
                    })
                    .collect();
                let writer = lock.await;
                let most = queued
                    .iter()
                    .map(|(turns, at)| turns.load(Ordering::SeqCst) - at)
                    .max()
                    .unwrap_or(0);
                (writer, most)
            }
        };
        let waited = Waited {
            batch_holds,
            time: asked.elapsed(),
            #[cfg(test)]
            queued: queued_at,
            #[cfg(test)]
            granted: crate::lock_timing::trace::sequence(),
        };
        #[cfg(test)]
        self.single_waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(waited);
        (
            Journal {
                store: self,
                writer,
            },
            waited,
        )
    }

    /// Whether the store is still being kept.
    #[cfg(test)]
    pub(crate) async fn is_on(&self) -> bool {
        let mut slot = self.writer.lock().await;
        self.settle(&mut slot).await.is_some()
    }

    /// Takes the writer back from a write a cancelled request left running,
    /// failing the store if that write failed. `None` if the store is off.
    async fn settle<'g>(&self, slot: &'g mut Slot) -> Option<&'g mut Writer> {
        if let Slot::Busy(handle) = slot {
            let finished = handle.await.unwrap_or_else(|e| {
                Err(io::Error::other(format!("the write did not finish: {e}")))
            });
            *slot = match finished {
                Ok(writer) => Slot::Ready(writer),
                Err(error) => {
                    self.fail(error);
                    Slot::Off
                }
            };
        }
        match slot {
            Slot::Ready(writer) => Some(writer),
            Slot::Busy(_) | Slot::Off => None,
        }
    }

    /// Gives the writer to `work` on a blocking thread and waits for it to
    /// give it back. If the caller is cancelled meanwhile, the work still
    /// finishes and the next [`settle`](Self::settle) collects it.
    async fn run_blocking<'g>(
        &self,
        slot: &'g mut Slot,
        work: impl FnOnce(Writer) -> io::Result<Writer> + Send + 'static,
    ) -> Option<&'g mut Writer> {
        match std::mem::replace(slot, Slot::Off) {
            Slot::Ready(writer) => {
                *slot = Slot::Busy(tokio::task::spawn_blocking(move || work(writer)));
            }
            other => *slot = other,
        }
        self.settle(slot).await
    }

    /// Every peer configured has had a session with this process whose first
    /// OPEN cleared the Forwarding State bit, so no peer retains a route
    /// from before this process (RFC 4724 §4.2: on F = 0 the Receiving
    /// Speaker "MUST immediately remove all the stale routes from the peer
    /// that it is retaining"). The file now covers what any peer may hold:
    /// its header is rewritten as confirmed, and flushed (#501).
    ///
    /// A write that fails fails the store, as an append's does. Does nothing
    /// to a store already confirmed or off.
    pub(crate) async fn confirm(&self) {
        let mut slot = self.writer.lock().await;
        match self.settle(&mut slot).await {
            Some(writer) if !writer.confirmed => {}
            _ => return,
        }
        let confirmed = self.run_blocking(&mut slot, |mut writer| {
            confirm_header(&writer.file)?;
            writer.confirmed = true;
            Ok(writer)
        });
        if confirmed.await.is_some() {
            tracing::info!(
                path = %self.path.display(),
                "every configured peer has had a session whose first OPEN cleared the \
                 Forwarding State bit: the originated-route store is confirmed, and a start \
                 after a crash may believe it"
            );
        }
    }

    /// Whether the header says confirmed. `None` if the store is off.
    #[cfg(test)]
    pub(crate) async fn is_confirmed(&self) -> Option<bool> {
        let mut slot = self.writer.lock().await;
        self.settle(&mut slot).await.map(|w| w.confirmed)
    }

    /// `CompleteReplay`: the stale records are no longer this speaker's
    /// state. Compacts without them, in the background.
    pub(crate) fn replay_completed(&self) {
        let store = self.clone();
        tokio::spawn(async move { store.compact(true).await });
    }

    /// Rewrites the file with one record per prefix (and, unless
    /// `drop_stale`, the stale ones before a mark), then renames it over the
    /// old one. Changes keep being written meanwhile; the lock is held only
    /// to copy those and rename.
    pub(crate) async fn compact(&self, drop_stale: bool) {
        let mut drop_stale = drop_stale;
        while self.compact_once(drop_stale).await {
            drop_stale = true;
        }
    }

    /// One compaction. True if `CompleteReplay` came during it and it kept
    /// the stale records, so another must drop them.
    async fn compact_once(&self, drop_stale: bool) -> bool {
        let len = {
            let mut slot = self.writer.lock().await;
            let Some(writer) = self.settle(&mut slot).await else {
                return false;
            };
            if drop_stale && !writer.stale {
                return false;
            }
            if writer.compacting {
                // The one under way may keep the stale records: drop them
                // after it.
                writer.drop_owed |= drop_stale;
                return false;
            }
            writer.compacting = true;
            writer.len
        };
        let path = Arc::clone(&self.path);
        let disk = Arc::clone(&self.disk);
        let written =
            tokio::task::spawn_blocking(move || write_compacted(&path, len, drop_stale, &*disk))
                .await
                .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));
        let mut slot = self.writer.lock().await;
        let Some(writer) = self.settle(&mut slot).await else {
            // Turned off meanwhile; what was written is of no use.
            let _ = fs::remove_file(compacting_path(&self.path));
            return false;
        };
        writer.compacting = false;
        let temp = match written {
            Ok(temp) => temp,
            Err(e) => {
                // The old file is whole and still kept: only space is lost.
                let _ = fs::remove_file(compacting_path(&self.path));
                tracing::warn!(
                    path = %self.path.display(),
                    error = %e,
                    "compacting the originated-route store failed; it is kept as it is"
                );
                return false;
            }
        };
        let path = Arc::clone(&self.path);
        let disk = Arc::clone(&self.disk);
        let swapped = self.run_blocking(&mut slot, move |old| {
            swap_in(&path, temp, len, old, drop_stale, &*disk)
        });
        match swapped.await {
            Some(writer) => std::mem::take(&mut writer.drop_owed) && writer.stale,
            None => false,
        }
    }

    /// Whether the file still holds a previous process's records.
    #[cfg(test)]
    pub(crate) async fn holds_stale(&self) -> Option<bool> {
        let mut slot = self.writer.lock().await;
        self.settle(&mut slot).await.map(|w| w.stale)
    }

    #[cfg(test)]
    pub(crate) async fn len(&self) -> Option<u64> {
        let mut slot = self.writer.lock().await;
        self.settle(&mut slot).await.map(|w| w.len)
    }
}

/// One batch's count of the holds it finished under the journal, for
/// [`OriginatedStore::journal_for_single`]. Registered with the store while
/// it lives.
pub(crate) struct BatchTurns(Arc<AtomicU64>);

impl BatchTurns {
    /// The batch finished one hold of the state lock under the journal.
    pub(crate) fn hold_applied(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl OriginatedStore {
    /// Registers a batch about to be applied (see [`BatchTurns`]).
    pub(crate) fn batch_turns(&self) -> BatchTurns {
        let turns = Arc::new(AtomicU64::new(0));
        let mut batches = self
            .batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        batches.retain(|b| b.strong_count() > 0);
        batches.push(Arc::downgrade(&turns));
        BatchTurns(turns)
    }
}

impl Journal<'_> {
    /// Writes `changes` and flushes them. On failure the store is invalidated
    /// and off for the rest of the process, and the caller applies the
    /// changes anyway.
    pub(crate) async fn persist(&mut self, changes: Changes) {
        if changes.is_empty() {
            return;
        }
        let store = self.store;
        if store.settle(&mut self.writer).await.is_none() {
            return;
        }
        let appended = store.run_blocking(&mut self.writer, move |mut writer| {
            append(&mut writer, &changes.0)?;
            Ok(writer)
        });
        let Some(writer) = appended.await else {
            return;
        };
        if !writer.compacting && writer.len - writer.compacted > COMPACT_FLOOR.max(writer.compacted)
        {
            let store = store.clone();
            tokio::spawn(async move { store.compact(false).await });
        }
    }
}

impl OriginatedStore {
    /// A write failed: the file can prove nothing any more. It is
    /// invalidated, and the store stays off for the rest of the process.
    fn fail(&self, error: io::Error) {
        let failed = Failed {
            error,
            invalidated: invalidate_on(&self.path, &*self.disk),
        };
        (self.on_failure)(&failed);
    }
}

/// Rewrites the belief byte as confirmed and flushes it. One byte, so a
/// crash leaves it either way; unconfirmed only costs F = 0.
fn confirm_header(file: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        file.write_all_at(&[CONFIRMED], BELIEF_AT as u64)?;
    }
    #[cfg(not(unix))]
    {
        let mut file = file;
        file.seek(SeekFrom::Start(BELIEF_AT as u64))?;
        file.write_all(&[CONFIRMED])?;
    }
    file.sync_data()
}

fn append(writer: &mut Writer, bytes: &[u8]) -> io::Result<()> {
    writer.file.seek(SeekFrom::Start(writer.len))?;
    writer.file.write_all(bytes)?;
    writer.file.sync_data()?;
    writer.len += bytes.len() as u64;
    Ok(())
}

/// Reads the whole file, and cuts off a torn last record. Opened without
/// following a symlink.
fn read_and_trim(path: &Path) -> io::Result<Result<Contents, Damage>> {
    let mut file = open_regular(path, false)?;
    let contents = match scan(&mut file, |_| {})? {
        Ok(contents) => contents,
        Err(damage) => return Ok(Err(damage)),
    };
    if contents.torn {
        let file = open_regular(path, true)?;
        file.set_len(contents.end)?;
        file.sync_all()?;
        tracing::info!(
            path = %path.display(),
            "the originated-route store ended in a record a crash cut short; it was never \
             flushed, so its change was never applied, and it is cut off"
        );
    }
    Ok(Ok(contents))
}

/// Moves a damaged file to `<path>.corrupt`, replacing an older one.
fn set_aside(path: &Path, disk: &dyn Disk) -> Result<PathBuf, io::Error> {
    let aside = corrupt_path(path);
    disk.rename(path, &aside)?;
    disk.sync_dir(parent_dir(path))?;
    Ok(aside)
}

/// A new, empty store, unconfirmed: this start did not believe what was
/// there before it, so a peer may hold routes it never will (#501).
fn start_file(path: &Path, disk: &Arc<dyn Disk>) -> io::Result<Writer> {
    OwnerOnlyFile::on(path.to_owned(), Arc::clone(disk)).create(&header(false))?;
    let file = open_regular(path, true)?;
    let len = HEADER_LEN as u64;
    Ok(Writer {
        file,
        len,
        compacted: len,
        stale: false,
        compacting: false,
        drop_owed: false,
        confirmed: false,
    })
}

/// The file read intact: keep it, and mark where this process begins. It
/// stays as confirmed, or not, as it was.
fn continue_file(path: &Path, contents: &Contents) -> io::Result<Writer> {
    let file = open_regular(path, true)?;
    let mut writer = Writer {
        file,
        len: contents.end,
        compacted: contents.end,
        stale: true,
        compacting: false,
        drop_owed: false,
        confirmed: contents.confirmed,
    };
    append(&mut writer, &mark())?;
    Ok(writer)
}

fn mark() -> Vec<u8> {
    let mut mark = Vec::new();
    record(&mut mark, Kind::Mark, None, &[]);
    mark
}

/// Writes the compacted copy of the first `len` bytes of `path` to its
/// compacting path, and flushes it. Two passes: the first finds each prefix's
/// last record, the second copies the originations that are last, in file
/// order, with a mark between the stale ones and the rest (unless
/// `drop_stale`, which leaves out everything before the last mark).
///
/// Memory: one entry per prefix in the file, not the routes.
fn write_compacted(
    path: &Path,
    len: u64,
    drop_stale: bool,
    disk: &dyn Disk,
) -> io::Result<fs::File> {
    let mut last = std::collections::HashMap::<Key, u64>::new();
    let mut last_mark = None;
    let first = scan(
        &mut open_regular(path, false)?.take(len),
        |read| match read.key {
            Some(key) => {
                last.insert(key, read.at);
            }
            None => last_mark = Some(read.at),
        },
    )?;
    if let Err(damage) = first {
        return Err(io::Error::other(format!(
            "the store changed under compaction: {damage}"
        )));
    }
    let temp_path = compacting_path(path);
    let _ = fs::remove_file(&temp_path);
    let mut temp = create_owner_only_rw(&temp_path)?;
    let mut out = io::BufWriter::with_capacity(1 << 20, &mut temp);
    // Unconfirmed until the swap, which copies the old file's belief under
    // the lock: a confirmation may come meanwhile.
    out.write_all(&header(false))?;
    // The stale part ends at the last mark. A file that keeps it keeps the
    // mark, even with nothing on one side of it.
    let keep_mark = last_mark.is_some() && !drop_stale;
    let mut marked = false;
    let mut copy_error = None;
    let second = scan(&mut open_regular(path, false)?.take(len), |read| {
        if copy_error.is_some() {
            return;
        }
        let stale = last_mark.is_some_and(|at| read.at < at);
        if keep_mark && !marked && !stale {
            marked = true;
            if let Err(e) = out.write_all(&mark()) {
                copy_error = Some(e);
                return;
            }
        }
        let keep = read.kind == Kind::Originate
            && read.key.is_some_and(|key| last.get(&key) == Some(&read.at))
            && !(drop_stale && stale);
        if keep && let Err(e) = out.write_all(read.bytes) {
            copy_error = Some(e);
        }
    })?;
    if let Some(e) = copy_error {
        return Err(e);
    }
    if let Err(damage) = second {
        return Err(io::Error::other(format!(
            "the store changed under compaction: {damage}"
        )));
    }
    if keep_mark && !marked {
        out.write_all(&mark())?;
    }
    out.flush()?;
    drop(out);
    disk.sync_file(&temp)?;
    Ok(temp)
}

/// Appends what was written after `len` to `temp`, renames it over `path`,
/// and continues with it. If anything fails before the rename, nothing has
/// changed and the old writer comes back. An error means the rename happened
/// but could not be made durable, or the new file could not be opened: the
/// store can prove nothing.
fn swap_in(
    path: &Path,
    mut temp: fs::File,
    len: u64,
    old: Writer,
    drop_stale: bool,
    disk: &dyn Disk,
) -> io::Result<Writer> {
    let temp_path = compacting_path(path);
    let tail = (|| {
        let mut from = open_regular(path, false)?;
        from.seek(SeekFrom::Start(len))?;
        let mut tail = Vec::new();
        (&mut from).take(old.len - len).read_to_end(&mut tail)?;
        if old.confirmed {
            temp.seek(SeekFrom::Start(BELIEF_AT as u64))?;
            temp.write_all(&[CONFIRMED])?;
        }
        temp.seek(SeekFrom::End(0))?;
        temp.write_all(&tail)?;
        disk.sync_file(&temp)?;
        temp.stream_position()
    })();
    let renamed = tail.and_then(|new_len| disk.rename(&temp_path, path).map(|()| new_len));
    let new_len = match renamed {
        Ok(new_len) => new_len,
        Err(e) => {
            let _ = fs::remove_file(&temp_path);
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "compacting the originated-route store failed; it is kept as it is"
            );
            return Ok(old);
        }
    };
    // From here the old file is gone: the new one must be durable and open.
    drop(temp);
    disk.sync_dir(parent_dir(path))?;
    Ok(Writer {
        file: open_regular(path, true)?,
        len: new_len,
        compacted: new_len,
        stale: old.stale && !drop_stale,
        compacting: false,
        // A `CompleteReplay` that came during this compaction is still owed.
        drop_owed: old.drop_owed,
        confirmed: old.confirmed,
    })
}

/// Creates `path`, which must not exist, owner-only, to write and read.
fn create_owner_only_rw(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
#[path = "originated_store_tests.rs"]
mod tests;
