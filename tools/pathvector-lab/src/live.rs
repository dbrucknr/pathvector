//! The probe judgement of [`crate::probe`], made live: the observe lab's
//! probe exporter (`pathvector-lab probe-exporter`, `lab/observe/README.md`).
//!
//! It reads the same two logs a run's report reads, the sender's (every
//! datagram sent: dst, seq, send time) and the sink's (every datagram
//! received), as they grow. Both reach it over a channel that is not the
//! probed path (files on a shared volume), so a probe lost in the network is
//! still in the sender's log: nothing about the sender's timeline is
//! inferred from the probes that arrive. The joining and the judging are
//! [`Join`], [`block_window`] and [`unblock_window`] themselves; this module
//! only decides *when* a window's result is final, and then reports exactly
//! what they return for it.
//!
//! The rules that make a result final are properties of the logs, not
//! tuned values:
//!
//! - A receipt is applied once the sender's log has a line sent at or after
//!   its receive time (or the sender has stopped), so the probe it is for is
//!   already in the join; one that is not was never sent (unexpected).
//! - A probe's fate is final once the sink's log has reached its send time
//!   plus `settle`. A receipt later than that is not applied: it is counted
//!   (`pv_lab_probe_late_receipts_total`), by [`offline`] too.
//! - A block window `[block t, unblock t)` is final once its unblock is
//!   marked, the sender's log has reached the unblock's t, and every probe of
//!   the window is final. Its block latency is `effective_within`, and its
//!   deliveries after the block `delivered_after_block`.
//! - An unblock's window ends at the next block mark. Its latency is final
//!   once its first delivered probe (in send order) and every probe before it
//!   are final and, if the next block is not marked yet, that probe's send
//!   time plus `settle` is behind the sink's log: a mark must be posted within
//!   `settle` of its t, and a later one is refused
//!   (`pv_lab_probe_late_marks_total`). With nothing delivered, it is
//!   unresolved once the next block is marked and every probe before it is
//!   final; until then it is pending.
//! - Nothing is guessed: if either log stops growing, results wait
//!   (`pv_lab_probe_pending`), and `pv_lab_probe_log_lag_seconds` shows how
//!   far behind each log is.
//!
//! Each rule is one function ([`applies`], [`drain_held`], [`late`],
//! [`final_at`], [`block_final`], [`unblock_step`]) that the live judgement
//! and [`offline`] both call, so the two cannot judge a log differently: a
//! snapshot of logs still being written is judged offline exactly as live
//! judges them at that point.
//!
//! What it holds does not grow with a window's length: each open window
//! folds its probes once, in send order, as they become final, keeping only
//! what `block_window` / `unblock_window` need of them; probes every window
//! has folded are forgotten once `keep` behind the sink's log. Offline judges
//! the whole window with those functions, so the fold is checked against
//! them.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use serde::Serialize;

use crate::probe::{Join, Line, Probe, block_window, unblock_window};

/// Whether a sink line received at `recv_t` is applied: the sender's log has
/// reached `recv_t` (`send_clock`), or the sender has stopped. Until then it
/// is held.
#[must_use]
pub fn applies(recv_t: f64, send_clock: f64, sender_stopped: bool) -> bool {
    sender_stopped || recv_t <= send_clock
}

/// Whether a receipt at `recv_t` of a probe sent at `sent` is late: after
/// the probe's fate was final. A late receipt is counted, not applied.
#[must_use]
pub fn late(recv_t: f64, sent: f64, settle: f64) -> bool {
    recv_t - sent > settle
}

/// Whether the fate of a probe sent at `sent` is final: the sink's log has
/// reached (`recv_clock`: the latest receive time applied) `sent + settle`.
#[must_use]
pub fn final_at(sent: f64, settle: f64, recv_clock: f64) -> bool {
    sent + settle <= recv_clock
}

/// Whether a block window ending at the unblock mark `until` is final: the
/// sender's log has reached `until`, and every probe sent before it is final.
#[must_use]
pub fn block_final(until: f64, send_clock: f64, fin: impl Fn(f64) -> bool) -> bool {
    send_clock >= until && fin(until)
}

/// What applying a sink line did ([`apply_recv_line`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The first receipt of a probe the sender sent: joined.
    First,
    /// A receipt after its probe's fate was final ([`late`]): counted, not
    /// applied.
    Late,
    /// A second receipt: the first one's time stands.
    Duplicate,
    /// Any other sink line (start, stop, an unexpected datagram): joined.
    Other,
}

/// Applies a sink line to `join`, as both judgements do. `forgotten` says
/// whether a probe the join no longer holds was sent (its receipt is then
/// late, not unexpected).
///
/// # Errors
///
/// If it is not a sink record ([`Join::recv`]).
pub fn apply_recv_line(
    join: &mut Join,
    l: &Line,
    settle: f64,
    forgotten: impl Fn(&str, u64) -> bool,
) -> Result<Applied, String> {
    if l.event == "recv"
        && let (Some(dst), Some(seq)) = (&l.dst, l.seq)
    {
        match join.probe(dst, seq) {
            Some(p) if late(l.t, p.sent, settle) => return Ok(Applied::Late),
            Some(p) if p.received.is_some() => return Ok(Applied::Duplicate),
            Some(_) => {
                join.recv(l)?;
                return Ok(Applied::First);
            }
            None if forgotten(dst, seq) => return Ok(Applied::Late),
            None => {}
        }
    }
    join.recv(l)?;
    Ok(Applied::Other)
}

/// What one probe of an unblock's window, in send order, decides
/// ([`unblock_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Lost, and final: look at the next probe.
    Pass,
    /// Not final yet: nothing after it can be judged.
    Wait,
    /// The first delivered probe, and final: the latency is its receipt.
    Done,
}

/// The unblock rule for one probe of the window, the earlier ones having
/// passed: a delivered probe is the result once no block mark can still end
/// the window before it (`next_marked`, or it is final); a lost one passes
/// once final.
pub fn unblock_step(p: &Probe, next_marked: bool, fin: impl Fn(f64) -> bool) -> Step {
    match p.received {
        Some(_) if next_marked || fin(p.sent) => Step::Done,
        None if fin(p.sent) => Step::Pass,
        _ => Step::Wait,
    }
}

/// Folds a block's window forward over `probes` (from its `next`): each
/// final probe of it, in send order, once. What it keeps is what
/// [`block_window`] reports for the live judgement: the first lost probe's
/// send time (`effective_within`) and the deliveries after it
/// (`delivered_after_block`). It stops at the first probe of the window not
/// final yet. Returns the probes looked at.
fn fold_block(w: &mut Window, probes: &[Probe], fin: impl Fn(f64) -> bool) -> u64 {
    let mut n = 0;
    for p in probes {
        n += 1;
        if w.holds(p) {
            if !fin(p.sent) {
                break;
            }
            match (p.received, w.first_lost) {
                (None, None) => w.first_lost = Some(p.sent),
                (Some(_), Some(_)) => w.after += 1,
                _ => {}
            }
        }
        w.next += 1;
    }
    n
}

/// Where an unblock's fold stopped ([`fold_unblock`]).
enum Unblocked {
    /// Its first delivered probe decided it ([`Step::Done`]): the latency.
    Restored(f64),
    /// A probe of it is not final yet ([`Step::Wait`]).
    Waiting,
    /// Every probe held passed: none delivered yet.
    Exhausted,
}

/// Folds an unblock's window forward over `probes` (from its `next`) by
/// [`unblock_step`], each probe once. Returns where it stopped and the
/// probes looked at.
fn fold_unblock(w: &mut Window, probes: &[Probe], fin: impl Fn(f64) -> bool) -> (Unblocked, u64) {
    let mut n = 0;
    for p in probes {
        n += 1;
        if w.holds(p) {
            match unblock_step(p, w.end.is_some(), &fin) {
                Step::Pass => {}
                Step::Wait => return (Unblocked::Waiting, n),
                Step::Done => {
                    let r = p.received.expect("a delivered probe");
                    return (Unblocked::Restored(r - w.t), n);
                }
            }
        }
        w.next += 1;
    }
    (Unblocked::Exhausted, n)
}

/// Applies the held sink lines the sender's log has reached ([`applies`]),
/// in order, with `apply`; a line `apply` rejects is skipped and counted,
/// never left to block the ones after it. Returns how many were rejected.
pub fn drain_held(
    held: &mut VecDeque<Line>,
    send_clock: f64,
    sender_stopped: bool,
    mut apply: impl FnMut(&Line) -> Result<(), String>,
) -> usize {
    let mut rejected = 0;
    while let Some(l) = held.pop_front() {
        if !applies(l.t, send_clock, sender_stopped) {
            held.push_front(l);
            break;
        }
        if apply(&l).is_err() {
            rejected += 1;
        }
    }
    rejected
}

/// The latency of the unblock at `t` whose window ends at the next block
/// mark `next` (None: not marked yet), once final: `Some(None)` is final and
/// unresolved; None, not final yet. `fin` is [`final_at`] at the current
/// state of the logs.
#[must_use]
pub fn unblock_final(
    probes: &[Probe],
    t: f64,
    next: Option<f64>,
    send_clock: f64,
    fin: impl Fn(f64) -> bool,
) -> Option<Option<f64>> {
    let end = next.unwrap_or(f64::INFINITY);
    for p in probes.iter().filter(|p| p.sent >= t && p.sent < end) {
        match unblock_step(p, next.is_some(), &fin) {
            Step::Pass => {}
            Step::Wait => return None,
            Step::Done => return Some(unblock_window(probes, t, end).restored_within),
        }
    }
    // Nothing delivered: unresolved once the window is closed and every
    // probe of it is in the sender's log and final.
    match next {
        Some(n) if block_final(n, send_clock, fin) => Some(None),
        _ => None,
    }
}

/// Upper bounds of the latency histograms' buckets, in seconds.
pub const BUCKETS: [f64; 21] = [
    0.001, 0.002, 0.003, 0.005, 0.0075, 0.01, 0.015, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3,
    0.5, 0.75, 1.0, 2.0, 5.0, 10.0,
];

/// One judged mark, as `/cycles` returns it. `latency` is None for an
/// unresolved one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub dst: String,
    pub op: &'static str,
    pub t: f64,
    pub latency: Option<f64>,
}

#[derive(Debug, Default, Clone)]
struct Histogram {
    counts: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

impl Histogram {
    fn observe(&mut self, v: f64) {
        self.count += 1;
        self.sum += v;
        for (c, b) in self.counts.iter_mut().zip(BUCKETS) {
            if v <= b {
                *c += 1;
            }
        }
    }

    fn render(&self, name: &str, labels: &str, out: &mut String) {
        for (b, c) in BUCKETS.iter().zip(self.counts) {
            let _ = writeln!(out, "{name}_bucket{{{labels},le=\"{b}\"}} {c}");
        }
        let _ = writeln!(out, "{name}_bucket{{{labels},le=\"+Inf\"}} {}", self.count);
        let _ = writeln!(out, "{name}_sum{{{labels}}} {:.9}", self.sum);
        let _ = writeln!(out, "{name}_count{{{labels}}} {}", self.count);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    Block,
    Unblock,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::Block => "block",
            Op::Unblock => "unblock",
        }
    }
}

/// Why a mark was refused.
#[derive(Debug, PartialEq)]
pub enum MarkError {
    NotATarget,
    /// Posted more than `settle` after its t: results it could change may be
    /// final already.
    Late,
}

/// A window not judged yet, and how far its fold has got. Each final probe
/// of it is folded once, in send order, and the fold keeps only what
/// [`block_window`] and [`unblock_window`] need of the probes behind it, so
/// what the window holds does not grow with its length.
#[derive(Debug, Clone, Copy)]
struct Window {
    /// The mark's t.
    t: f64,
    /// The mark that ends it, once made: a block's unblock, an unblock's
    /// next block.
    end: Option<f64>,
    /// The position (in all probes ever sent to the target) of the next probe
    /// to fold; every probe before it is folded or outside the window.
    next: usize,
    /// A block's first lost probe's send time, once folded.
    first_lost: Option<f64>,
    /// A block's deliveries folded after its first loss.
    after: usize,
}

impl Window {
    fn new(t: f64, next: usize) -> Self {
        Window {
            t,
            end: None,
            next,
            first_lost: None,
            after: 0,
        }
    }

    fn holds(&self, p: &Probe) -> bool {
        p.sent >= self.t && self.end.is_none_or(|e| p.sent < e)
    }
}

#[derive(Debug, Default)]
struct Target {
    control: String,
    /// Blocks not judged yet.
    blocks: Vec<Window>,
    /// Unblocks not judged yet.
    unblocks: Vec<Window>,
    hist: BTreeMap<Op, Histogram>,
    last: BTreeMap<Op, f64>,
    marks: BTreeMap<Op, u64>,
    unresolved: BTreeMap<Op, u64>,
    delivered_after_block: usize,
    received: u64,
    received_control: u64,
    control_lost: u64,
    /// The position (in all probes ever sent to the control) of the next
    /// control probe whose fate to count; every one before it is counted.
    control_next: usize,
    /// Whether a counted control probe was received.
    control_up: bool,
}

/// The live judgement of one sender's and one sink's logs.
#[derive(Debug)]
pub struct Live {
    settle: f64,
    /// Seconds of final probes kept in memory, behind the sink's log.
    keep: f64,
    join: Join,
    targets: BTreeMap<String, Target>,
    /// The latest send time in the sender's log.
    send_clock: f64,
    /// The latest receive time applied from the sink's log.
    recv_clock: f64,
    /// Sink lines waiting for the sender's log to reach them.
    held: VecDeque<Line>,
    /// Per dst, the highest seq forgotten (`keep`), to tell a very late
    /// receipt from an unexpected one.
    forgotten: BTreeMap<String, u64>,
    late_receipts: u64,
    late_marks: u64,
    /// Lines of either log that were not records, or were rejected: skipped.
    bad_lines: usize,
    /// Probes looked at by the folds: the work of judging.
    scanned: u64,
    rows: VecDeque<Row>,
}

const ROWS_KEPT: usize = 10_000;

impl Live {
    /// `pairs`: (target, control) destinations. `settle`: seconds after its
    /// send a probe's fate is final.
    #[must_use]
    pub fn new(pairs: &[(String, String)], settle: f64) -> Self {
        let targets = pairs
            .iter()
            .map(|(t, c)| {
                (
                    t.clone(),
                    Target {
                        control: c.clone(),
                        ..Target::default()
                    },
                )
            })
            .collect();
        Live {
            settle,
            keep: (4.0 * settle).max(60.0),
            join: Join::default(),
            targets,
            send_clock: f64::NEG_INFINITY,
            recv_clock: f64::NEG_INFINITY,
            held: VecDeque::new(),
            forgotten: BTreeMap::new(),
            late_receipts: 0,
            late_marks: 0,
            bad_lines: 0,
            scanned: 0,
            rows: VecDeque::new(),
        }
    }

    /// Adds a line of the sender's log.
    ///
    /// # Errors
    ///
    /// If it is not a sender record.
    pub fn sent_line(&mut self, raw: &str) -> Result<(), String> {
        let r = Join::line(raw).and_then(|l| {
            self.join.sent(&l)?;
            self.send_clock = self.send_clock.max(l.t);
            Ok(())
        });
        if r.is_err() {
            self.bad_lines += 1;
        }
        self.apply_held();
        r
    }

    /// Adds a line of the sink's log. It is applied once the sender's log
    /// reaches it; a record then rejected is counted ([`Live::bad_lines`])
    /// and skipped, as [`offline`] does.
    ///
    /// # Errors
    ///
    /// If it is not a record at all (counted too).
    pub fn recv_line(&mut self, raw: &str) -> Result<(), String> {
        let l = Join::line(raw).inspect_err(|_| self.bad_lines += 1)?;
        self.held.push_back(l);
        self.apply_held();
        Ok(())
    }

    fn apply_held(&mut self) {
        let mut held = std::mem::take(&mut self.held);
        let stopped = self.join.streams.sender_stopped;
        let send_clock = self.send_clock;
        let rejected = drain_held(&mut held, send_clock, stopped, |l| self.apply_recv(l));
        self.bad_lines += rejected;
        self.held = held;
    }

    fn apply_recv(&mut self, l: &Line) -> Result<(), String> {
        self.recv_clock = self.recv_clock.max(l.t);
        let forgotten = &self.forgotten;
        let applied = apply_recv_line(&mut self.join, l, self.settle, |dst, seq| {
            forgotten.get(dst).is_some_and(|&f| seq <= f)
        })?;
        match (applied, &l.dst) {
            (Applied::Late, _) => self.late_receipts += 1,
            (Applied::First, Some(dst)) => {
                if let Some(t) = self.targets.get_mut(dst) {
                    t.received += 1;
                } else if let Some(t) = self.targets.values_mut().find(|t| t.control == *dst) {
                    t.received_control += 1;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether a mark of `dst` at `t` would be accepted now, without applying
    /// it ([`Live::mark`] with nothing in between accepts it). A late mark of a
    /// target is counted.
    ///
    /// # Errors
    ///
    /// If `dst` is not a target, or the mark is late (see the module doc).
    pub fn admit_mark(&mut self, dst: &str, t: f64) -> Result<(), MarkError> {
        if t + self.settle <= self.recv_clock {
            if self.targets.contains_key(dst) {
                self.late_marks += 1;
            }
            return Err(MarkError::Late);
        }
        if self.targets.contains_key(dst) {
            Ok(())
        } else {
            Err(MarkError::NotATarget)
        }
    }

    /// Marks a block or unblock of `dst` requested at `t`.
    ///
    /// # Errors
    ///
    /// As [`Live::admit_mark`].
    ///
    /// # Panics
    ///
    /// Never: `dst` was looked up first.
    pub fn mark(&mut self, dst: &str, op: Op, t: f64) -> Result<(), MarkError> {
        self.admit_mark(dst, t)?;
        // An admitted mark's t is after every final probe's send time
        // (`t + settle > recv_clock >= sent + settle`), so no probe a window
        // has folded can fall outside the window this mark ends.
        let first = self.join.first_index(dst);
        let tg = self.targets.get_mut(dst).expect("a target");
        *tg.marks.entry(op).or_default() += 1;
        match op {
            Op::Block => {
                // A block with no unblock has no window (as in a run's
                // report): it is replaced by this one, unresolved.
                let open: Vec<f64> = tg
                    .blocks
                    .iter()
                    .filter(|b| b.end.is_none())
                    .map(|b| b.t)
                    .collect();
                tg.blocks.retain(|b| b.end.is_some());
                for b in open {
                    self.record(dst, Op::Block, b, None);
                }
                let tg = self.targets.get_mut(dst).expect("a target");
                for u in &mut tg.unblocks {
                    u.end.get_or_insert(t);
                }
                tg.blocks.push(Window::new(t, first));
            }
            Op::Unblock => {
                for b in &mut tg.blocks {
                    b.end.get_or_insert(t);
                }
                tg.unblocks.push(Window::new(t, first));
            }
        }
        Ok(())
    }

    /// Judges every window whose result is final, and forgets probes no
    /// longer needed.
    pub fn advance(&mut self) {
        let names: Vec<String> = self.targets.keys().cloned().collect();
        for dst in &names {
            self.advance_target(dst);
        }
        self.forget();
    }

    fn record(&mut self, dst: &str, op: Op, t: f64, latency: Option<f64>) {
        let tg = self.targets.get_mut(dst).expect("a target");
        match latency {
            Some(v) => {
                tg.hist.entry(op).or_default().observe(v);
                tg.last.insert(op, v);
            }
            None => *tg.unresolved.entry(op).or_default() += 1,
        }
        self.rows.push_back(Row {
            dst: dst.to_string(),
            op: op.name(),
            t,
            latency,
        });
        while self.rows.len() > ROWS_KEPT {
            self.rows.pop_front();
        }
    }

    fn advance_target(&mut self, dst: &str) {
        let (settle, recv_clock, send_clock) = (self.settle, self.recv_clock, self.send_clock);
        let fin = |s: f64| final_at(s, settle, recv_clock);
        let join = &self.join;
        let tg = self.targets.get_mut(dst).expect("a target");
        let mut scanned = 0;
        // Each window folds the probes it has not folded yet, and is judged
        // once final: the work is the probes newly final, not the window.
        let mut blocks = Vec::new();
        tg.blocks.retain_mut(|w| {
            scanned += fold_block(w, join.probes_from(dst, w.next), fin);
            let done = w.end.is_some_and(|u| block_final(u, send_clock, fin));
            if done {
                blocks.push(*w);
            }
            !done
        });
        let mut unblocks = Vec::new();
        tg.unblocks.retain_mut(|w| {
            let (fold, n) = fold_unblock(w, join.probes_from(dst, w.next), fin);
            scanned += n;
            let latency = match fold {
                Unblocked::Restored(l) => Some(Some(l)),
                Unblocked::Waiting => None,
                // Nothing delivered: unresolved once the window is closed
                // and every probe of it is in the sender's log and final.
                Unblocked::Exhausted => w
                    .end
                    .is_some_and(|n| block_final(n, send_clock, fin))
                    .then_some(None),
            };
            if let Some(l) = latency {
                unblocks.push((w.t, l));
            }
            latency.is_none()
        });

        // Control probes whose fate is final: lost unless received, once
        // one sent before has been (the path was up: the probes the sender
        // sent before the sink or the route was there are not losses).
        let (mut lost, mut up) = (0, tg.control_up);
        for p in join.probes_from(&tg.control, tg.control_next) {
            scanned += 1;
            if !fin(p.sent) {
                break;
            }
            up |= p.received.is_some();
            lost += u64::from(up && p.received.is_none());
            tg.control_next += 1;
        }
        tg.control_lost += lost;
        tg.control_up = up;
        self.scanned += scanned;

        for w in blocks {
            self.targets
                .get_mut(dst)
                .expect("a target")
                .delivered_after_block += w.after;
            self.record(dst, Op::Block, w.t, w.first_lost.map(|s| s - w.t));
        }
        for (t, latency) in unblocks {
            self.record(dst, Op::Unblock, t, latency);
        }
    }

    /// Forgets the probes no window or count still needs: those every fold
    /// has passed, once `keep` behind the sink's log (kept that long only so
    /// that a very late receipt is told from an unexpected one). What stays
    /// is bounded by `keep` and the probes not final yet, whatever the
    /// windows' lengths.
    fn forget(&mut self) {
        let horizon = self.recv_clock - self.keep;
        let dsts: Vec<String> = self.join.streams.by_dst.keys().cloned().collect();
        for dst in dsts {
            let mut pin = usize::MAX;
            if let Some(tg) = self.targets.get(&dst) {
                for w in tg.blocks.iter().chain(&tg.unblocks) {
                    pin = pin.min(w.next);
                }
            }
            if let Some(tg) = self.targets.values().find(|t| t.control == dst) {
                pin = pin.min(tg.control_next);
            }
            let v = &self.join.streams.by_dst[&dst];
            let n = v
                .iter()
                .take_while(|p| p.sent < horizon)
                .count()
                .min(pin.saturating_sub(self.join.first_index(&dst)));
            if n > 0 {
                self.forgotten.insert(dst.clone(), v[n - 1].seq);
                self.join.drop_front(&dst, n);
            }
        }
    }

    /// The judged marks made at or after `since`, oldest first (`latency`
    /// null: unresolved).
    #[must_use]
    pub fn cycles(&self, since: f64) -> Vec<&Row> {
        let mut rows: Vec<&Row> = self.rows.iter().filter(|r| r.t >= since).collect();
        rows.sort_by(|a, b| a.t.total_cmp(&b.t));
        rows
    }

    /// Every judged mark, unresolved ones included, in judgement order.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        self.rows.iter().cloned().collect()
    }

    /// Marks not judged yet, per target and op.
    #[must_use]
    pub fn pending(&self) -> BTreeMap<(String, &'static str), usize> {
        let mut out = BTreeMap::new();
        for (dst, tg) in &self.targets {
            out.insert((dst.clone(), "block"), tg.blocks.len());
            out.insert((dst.clone(), "unblock"), tg.unblocks.len());
        }
        out
    }

    /// Deliveries after the block over every judged window of `dst`.
    #[must_use]
    pub fn delivered_after_block(&self, dst: &str) -> usize {
        self.targets.get(dst).map_or(0, |t| t.delivered_after_block)
    }

    /// Control probes of `dst`'s pair judged lost.
    #[must_use]
    pub fn control_lost(&self, dst: &str) -> u64 {
        self.targets.get(dst).map_or(0, |t| t.control_lost)
    }

    #[must_use]
    pub fn late_receipts(&self) -> u64 {
        self.late_receipts
    }

    #[must_use]
    pub fn late_marks(&self) -> u64 {
        self.late_marks
    }

    /// Probes held in memory, over every destination.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.join.streams.by_dst.values().map(Vec::len).sum()
    }

    /// Sink lines held: the sender's log has not reached them yet.
    #[must_use]
    pub fn held_receipts(&self) -> usize {
        self.held.len()
    }

    /// Lines of either log skipped: not records, or rejected when applied.
    #[must_use]
    pub fn bad_lines(&self) -> usize {
        self.bad_lines
    }

    /// Probes the folds have looked at, in all: the judging work done.
    #[must_use]
    pub fn scanned(&self) -> u64 {
        self.scanned
    }

    /// The Prometheus text exposition, at wall-clock time `now`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render(&self, now: f64) -> String {
        let mut o = String::new();
        let ops = [Op::Block, Op::Unblock];
        for (op, help) in [
            (
                Op::Block,
                "First lost target probe's send time minus the block RPC time (probe.rs block_window effective_within).",
            ),
            (
                Op::Unblock,
                "First delivered target probe's receive time minus the unblock RPC time (probe.rs unblock_window restored_within).",
            ),
        ] {
            let name = format!("pv_lab_probe_{}_seconds", op.name());
            let _ = writeln!(o, "# HELP {name} {help}");
            let _ = writeln!(o, "# TYPE {name} histogram");
            for (dst, tg) in &self.targets {
                tg.hist.get(&op).cloned().unwrap_or_default().render(
                    &name,
                    &format!("dst=\"{dst}\""),
                    &mut o,
                );
            }
        }
        let mut family = |name: &str, kind: &str, help: &str, rows: Vec<(String, String)>| {
            let _ = writeln!(o, "# HELP {name} {help}");
            let _ = writeln!(o, "# TYPE {name} {kind}");
            for (labels, v) in rows {
                if labels.is_empty() {
                    let _ = writeln!(o, "{name} {v}");
                } else {
                    let _ = writeln!(o, "{name}{{{labels}}} {v}");
                }
            }
        };
        let per_op = |f: &dyn Fn(&Target, Op) -> String| -> Vec<(String, String)> {
            self.targets
                .iter()
                .flat_map(|(dst, tg)| {
                    ops.iter()
                        .map(move |&op| (format!("dst=\"{dst}\",op=\"{}\"", op.name()), f(tg, op)))
                })
                .collect()
        };
        family(
            "pv_lab_probe_last_seconds",
            "gauge",
            "The latest judged latency of each kind.",
            per_op(&|tg, op| tg.last.get(&op).map_or("NaN".into(), f64::to_string)),
        );
        family(
            "pv_lab_probe_marks_total",
            "counter",
            "Blocks and unblocks marked by the driver.",
            per_op(&|tg, op| tg.marks.get(&op).copied().unwrap_or(0).to_string()),
        );
        family(
            "pv_lab_probe_unresolved_total",
            "counter",
            "Marks judged with no latency: a block with nothing lost in its window (or no unblock), an unblock with nothing delivered before the next block.",
            per_op(&|tg, op| tg.unresolved.get(&op).copied().unwrap_or(0).to_string()),
        );
        family(
            "pv_lab_probe_pending",
            "gauge",
            "Marks not judged yet: their windows are not final (see pv_lab_probe_log_lag_seconds).",
            per_op(&|tg, op| {
                match op {
                    Op::Block => tg.blocks.len(),
                    Op::Unblock => tg.unblocks.len(),
                }
                .to_string()
            }),
        );
        let mut received = Vec::new();
        for (dst, tg) in &self.targets {
            received.push((
                format!("dst=\"{dst}\",role=\"target\""),
                tg.received.to_string(),
            ));
            received.push((
                format!("dst=\"{}\",role=\"control\"", tg.control),
                tg.received_control.to_string(),
            ));
        }
        family(
            "pv_lab_probe_received_total",
            "counter",
            "Probes the sink received (each probe once; receipts later than --settle excluded).",
            received,
        );
        family(
            "pv_lab_probe_control_lost_total",
            "counter",
            "Control probes in the sender's log never received within --settle, after the first that was (must stay 0).",
            self.targets
                .values()
                .map(|tg| {
                    (
                        format!("dst=\"{}\"", tg.control),
                        tg.control_lost.to_string(),
                    )
                })
                .collect(),
        );
        family(
            "pv_lab_probe_delivered_after_block",
            "gauge",
            "Target probes of a block window delivered after its first lost one (probe.rs block_window), over every judged window. Must stay 0.",
            self.targets
                .iter()
                .map(|(dst, tg)| {
                    (
                        format!("dst=\"{dst}\""),
                        tg.delivered_after_block.to_string(),
                    )
                })
                .collect(),
        );
        family(
            "pv_lab_probe_late_receipts_total",
            "counter",
            "Receipts more than --settle after their send: not applied, so live results may differ from a report of the same logs. Must stay 0.",
            vec![(String::new(), self.late_receipts.to_string())],
        );
        family(
            "pv_lab_probe_late_marks_total",
            "counter",
            "Marks refused because they were posted more than --settle after their t. Must stay 0.",
            vec![(String::new(), self.late_marks.to_string())],
        );
        family(
            "pv_lab_probe_unexpected_total",
            "counter",
            "Datagrams the sink could not decode, or for a (dst, seq) the sender never logged.",
            vec![(String::new(), self.join.streams.unexpected.to_string())],
        );
        let s = &self.join.streams;
        family(
            "pv_lab_probe_sink_up",
            "gauge",
            "1 while the sink's log says it runs.",
            vec![(
                String::new(),
                u8::from(s.sink_started && !s.sink_stopped).to_string(),
            )],
        );
        let lag = |c: f64| {
            if c.is_finite() {
                (now - c).to_string()
            } else {
                "NaN".into()
            }
        };
        family(
            "pv_lab_probe_log_lag_seconds",
            "gauge",
            "Wall-clock time minus the latest time in each log (sent: send times; recv: receive times applied). Results wait while it grows.",
            vec![
                ("log=\"sent\"".into(), lag(self.send_clock)),
                ("log=\"recv\"".into(), lag(self.recv_clock)),
            ],
        );
        family(
            "pv_lab_probe_held_receipts",
            "gauge",
            "Sink lines waiting for the sender's log to reach their time.",
            vec![(String::new(), self.held.len().to_string())],
        );
        o
    }
}

/// A run's judgement from its logs as they are now (whole, or a snapshot
/// taken while they were written), by the same rules as the live judgement
/// ([`applies`], [`late`], [`final_at`], [`block_final`], [`unblock_final`],
/// [`apply_recv_line`]) and with windows judged by [`block_window`] and
/// [`unblock_window`] directly: the reference the live judgement is tested
/// against, and the `probe-judge` subcommand's output.
///
/// It does not share the live judgement's incremental state (when each
/// window is looked at, what is forgotten): it applies the rules once, to the
/// logs as they stand. Marks are `(dst, op, t)` in the order they were made.
/// A block's window is up to the next unblock (a block followed by another
/// block is unresolved; one with no mark after it is pending); an unblock's,
/// up to the next block. A probe whose fate is not final yet is counted in
/// `not_final`, never as lost; a mark whose result is not, in `pending`.
#[must_use]
pub fn offline(
    sent_log: &str,
    recv_log: &str,
    marks: &[(String, Op, f64)],
    settle: f64,
) -> Offline {
    let mut join = Join::default();
    let mut bad_lines = 0;
    let mut send_clock = f64::NEG_INFINITY;
    for raw in sent_log.lines().filter(|l| !l.trim().is_empty()) {
        match Join::line(raw).and_then(|l| join.sent(&l).map(|()| l.t)) {
            Ok(t) => send_clock = send_clock.max(t),
            Err(_) => bad_lines += 1,
        }
    }
    // Sink lines in order, held and applied as the live judgement does
    // ([`drain_held`]): a record rejected is skipped and counted.
    let stopped = join.streams.sender_stopped;
    let mut queue = VecDeque::new();
    for raw in recv_log.lines().filter(|l| !l.trim().is_empty()) {
        match Join::line(raw) {
            Ok(l) => queue.push_back(l),
            Err(_) => bad_lines += 1,
        }
    }
    let (mut recv_clock, mut late_receipts) = (f64::NEG_INFINITY, 0);
    bad_lines += drain_held(&mut queue, send_clock, stopped, |l| {
        recv_clock = recv_clock.max(l.t);
        if apply_recv_line(&mut join, l, settle, |_, _| false)? == Applied::Late {
            late_receipts += 1;
        }
        Ok(())
    });
    let held = queue.len();
    let streams = join.streams;
    let fin = |sent: f64| final_at(sent, settle, recv_clock);
    let empty = Vec::new();
    let (mut rows, mut after, mut pending) = (Vec::new(), BTreeMap::new(), 0);
    let mut dsts: Vec<&String> = marks.iter().map(|m| &m.0).collect();
    dsts.sort();
    dsts.dedup();
    for dst in dsts {
        let probes = streams.by_dst.get(dst).unwrap_or(&empty);
        let mine: Vec<(Op, f64)> = marks
            .iter()
            .filter(|m| &m.0 == dst)
            .map(|m| (m.1, m.2))
            .collect();
        for (i, &(op, t)) in mine.iter().enumerate() {
            let judged = match (op, mine.get(i + 1)) {
                (Op::Block, Some(&(Op::Unblock, until))) => block_final(until, send_clock, fin)
                    .then(|| {
                        let w = block_window(probes, t, until);
                        *after.entry(dst.clone()).or_default() += w.delivered_after_block;
                        w.effective_within
                    }),
                (Op::Block, Some(&(Op::Block, _))) => Some(None),
                (Op::Block, None) => None,
                (Op::Unblock, _) => {
                    let next = mine[i + 1..].iter().find(|m| m.0 == Op::Block).map(|m| m.1);
                    unblock_final(probes, t, next, send_clock, fin)
                }
            };
            match judged {
                Some(latency) => rows.push(Row {
                    dst: dst.clone(),
                    op: op.name(),
                    t,
                    latency,
                }),
                None => pending += 1,
            }
        }
    }
    let (mut lost, mut not_final) = (BTreeMap::new(), BTreeMap::new());
    for (d, v) in &streams.by_dst {
        // In send order, the probes whose fate is final; lost once the path
        // was up (a probe sent before it had been received).
        let done: Vec<&Probe> = v.iter().take_while(|p| fin(p.sent)).collect();
        let up = done.iter().skip_while(|p| p.received.is_none());
        lost.insert(d.clone(), up.filter(|p| p.received.is_none()).count());
        not_final.insert(d.clone(), v.len() - done.len());
    }
    Offline {
        rows,
        after,
        lost,
        not_final,
        pending,
        late_receipts,
        held,
        unexpected: streams.unexpected,
        bad_lines,
    }
}

/// A run's judgement from its logs: see [`offline`].
#[derive(Debug, Serialize)]
pub struct Offline {
    /// Every judged mark, in mark order per target; `latency` None:
    /// unresolved.
    pub rows: Vec<Row>,
    /// Deliveries after the block over each target's judged block windows.
    pub after: BTreeMap<String, usize>,
    /// Probes whose fate is final and that were not received, per
    /// destination, after the first one that was (before it, the path was
    /// not up yet).
    pub lost: BTreeMap<String, usize>,
    /// Probes whose fate is not final yet, per destination: sent less than
    /// `settle` before the sink's log ends.
    pub not_final: BTreeMap<String, usize>,
    /// Marks whose result is not final yet.
    pub pending: usize,
    /// Receipts later than `settle` after their send: counted, not applied.
    pub late_receipts: usize,
    /// Sink lines past the end of the sender's log: not applied.
    pub held: usize,
    /// Datagrams the sink received that no sender line accounts for.
    pub unexpected: usize,
    /// Lines of either log that are not records: skipped.
    pub bad_lines: usize,
}
