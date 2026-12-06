//! Replays of probe logs through the live judgement (`pathvector_lab::live`,
//! the observe lab's exporter), each requiring its results to equal what a
//! run's report computes from the same logs (`live::offline`: `probe::parse`,
//! `block_window`, `unblock_window`).
//!
//! The streams are those that broke the earlier, inferring exporter: a late
//! receipt inside a window, a late receipt from before it, a tick straddling
//! the block RPC, a tick lost whole at a window's leading edge (the lost
//! control's latency), reordered controls, and a long streak with every
//! probe lost. Then what the live judgement does when its inputs misbehave:
//! a lagging sender's log, a late mark, a receipt later than `settle`.

use pathvector_lab::live::{Live, MarkError, Offline, Op, Row, offline};

const TARGET: &str = "203.0.113.10";
const CONTROL: &str = "203.0.113.11";
const TICK: f64 = 0.01;
const T0: f64 = 1000.0;
const SETTLE: f64 = 0.5;
/// A control leaves this long after its target, in each tick.
const DELTA: f64 = 0.000_01;
const DELAY: f64 = 0.000_2;

fn sent(q: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let k = q as f64;
    T0 + k * TICK
}

#[derive(Clone, Copy)]
enum Fate {
    /// Received this long after its send.
    In(f64),
    Lost,
}
use Fate::{In, Lost};

enum Ev {
    Sent(String),
    Recv(String),
    Mark(Op, f64),
}

/// A probe stream, its two logs, and the marks, with when each reaches the
/// exporter.
#[derive(Default)]
struct Run {
    events: Vec<(f64, Ev)>,
    recv: Vec<(f64, String)>,
    sent: Vec<String>,
    marks: Vec<(String, Op, f64)>,
    /// How long after its send a sender's line reaches the exporter.
    send_log_lag: f64,
}

impl Run {
    fn probe(&mut self, dst: &str, q: u64, t: f64, fate: Fate) {
        let line = format!(r#"{{"event":"sent","dst":"{dst}","seq":{q},"t":{t}}}"#);
        self.sent.push(line.clone());
        self.events.push((t + self.send_log_lag, Ev::Sent(line)));
        if let In(d) = fate {
            let r = t + d;
            let line =
                format!(r#"{{"event":"recv","dst":"{dst}","seq":{q},"t_sent":{t},"t":{r}}}"#);
            self.recv.push((r, line.clone()));
            self.events.push((r, Ev::Recv(line)));
        }
    }

    fn tick(&mut self, q: u64, target: Fate, control: Fate) {
        self.probe(TARGET, q, sent(q), target);
        self.probe(CONTROL, q, sent(q) + DELTA, control);
    }

    fn ticks(&mut self, qs: std::ops::Range<u64>, target: Fate, control: Fate) {
        for q in qs {
            self.tick(q, target, control);
        }
    }

    /// A mark of an RPC at `t`, posted `after` it.
    fn mark(&mut self, op: Op, t: f64, after: f64) {
        self.marks.push((TARGET.into(), op, t));
        self.events.push((t + after, Ev::Mark(op, t)));
    }

    fn logs(&self) -> (String, String) {
        let mut recv = self.recv.clone();
        recv.sort_by(|a, b| a.0.total_cmp(&b.0));
        let join = |v: Vec<String>| v.into_iter().map(|l| l + "\n").collect::<String>();
        (
            join(self.sent.clone()),
            join(recv.into_iter().map(|r| r.1).collect()),
        )
    }

    /// Feeds every line and mark in the order they reach the exporter.
    fn live(mut self) -> (Live, Self) {
        let mut live = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
        let mut events = std::mem::take(&mut self.events);
        events.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, e) in &events {
            match e {
                Ev::Sent(l) => live.sent_line(l).expect("a sender line"),
                Ev::Recv(l) => live.recv_line(l).expect("a sink line"),
                Ev::Mark(op, t) => {
                    let _ = live.mark(TARGET, *op, *t);
                }
            }
            live.advance();
        }
        self.events = events;
        (live, self)
    }

    /// The run as it stood at `cut`: the live judgement fed everything that
    /// had reached the exporter by then, and the logs and `marks.log` a
    /// snapshot taken then holds (the marks live accepted).
    fn at(&self, cut: f64) -> (Live, String, String, Vec<(String, Op, f64)>) {
        let mut live = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
        let mut events: Vec<&(f64, Ev)> = self.events.iter().collect();
        events.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (mut sent_log, mut recv_log, mut marks) = (String::new(), String::new(), Vec::new());
        for ev in events.into_iter().take_while(|e| e.0 <= cut) {
            match &ev.1 {
                Ev::Sent(l) => {
                    live.sent_line(l).expect("a sender line");
                    sent_log.push_str(l);
                    sent_log.push('\n');
                }
                Ev::Recv(l) => {
                    live.recv_line(l).expect("a sink line");
                    recv_log.push_str(l);
                    recv_log.push('\n');
                }
                &Ev::Mark(op, t) => {
                    if live.mark(TARGET, op, t).is_ok() {
                        marks.push((TARGET.to_string(), op, t));
                    }
                }
            }
            live.advance();
        }
        (live, sent_log, recv_log, marks)
    }
}

fn sorted(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_by(|a, b| a.t.total_cmp(&b.t).then(a.op.cmp(b.op)));
    rows
}

/// Live results equal the report's, every mark is judged, and returns the
/// report's rows.
fn assert_same(run: Run) -> Vec<Row> {
    let (live, run) = run.live();
    let (sent_log, recv_log) = run.logs();
    let want = offline(&sent_log, &recv_log, &run.marks, SETTLE);
    assert!(
        live.pending().values().all(|&n| n == 0),
        "pending: {:?}",
        live.pending()
    );
    assert_eq!(want.pending, 0);
    assert_agree(&live, &want);
    want.rows
}

/// Live and offline say the same of the same logs: judged rows, deliveries
/// after a block, control losses, pending marks, late receipts.
fn assert_agree(live: &Live, want: &Offline) {
    assert_eq!(sorted(live.rows()), sorted(want.rows.clone()));
    assert_eq!(
        live.delivered_after_block(TARGET),
        want.after.get(TARGET).copied().unwrap_or(0)
    );
    assert_eq!(
        live.control_lost(TARGET),
        want.lost.get(CONTROL).copied().unwrap_or(0) as u64
    );
    assert_eq!(
        live.pending().values().sum::<usize>(),
        want.pending,
        "pending"
    );
    assert_eq!(
        live.late_receipts(),
        u64::try_from(want.late_receipts).unwrap(),
        "late"
    );
    assert_eq!(live.bad_lines(), want.bad_lines, "bad lines");
}

/// Block at seq 5's send, unblock at seq 8's; enough clean ticks after for
/// every result to be final.
fn cycle(run: &mut Run, blocked: impl Fn(&mut Run)) {
    run.ticks(0..5, In(DELAY), In(DELAY));
    run.mark(Op::Block, sent(5), 0.003);
    blocked(run);
    run.mark(Op::Unblock, sent(8), 0.003);
    run.ticks(8..120, In(DELAY), In(DELAY));
}

fn latency(rows: &[Row], op: &str) -> Option<f64> {
    rows.iter().find(|r| r.op == op).and_then(|r| r.latency)
}

#[test]
fn a_late_receipt_inside_the_window_counts_after_the_block() {
    let mut run = Run::default();
    cycle(&mut run, |r| {
        r.tick(5, In(DELAY), In(DELAY));
        r.tick(6, Lost, In(DELAY));
        r.tick(7, In(0.2), In(DELAY)); // arrives after the unblock mark
    });
    let rows = assert_same(run);
    assert!(latency(&rows, "block").is_some());
}

#[test]
fn a_late_receipt_from_before_the_window_does_not_count() {
    let mut run = Run::default();
    run.ticks(0..3, In(DELAY), In(DELAY));
    run.tick(3, In(0.2), In(DELAY));
    run.tick(4, In(DELAY), In(DELAY));
    run.mark(Op::Block, sent(5), 0.003);
    run.tick(5, In(DELAY), In(DELAY));
    run.tick(6, Lost, In(DELAY));
    run.tick(7, Lost, In(DELAY));
    run.mark(Op::Unblock, sent(8), 0.003);
    run.ticks(8..120, In(DELAY), In(DELAY));
    assert_same(run);
}

#[test]
fn a_tick_straddling_the_block_rpc_is_placed_by_its_target() {
    for received in [true, false] {
        let mut run = Run::default();
        run.ticks(0..5, In(DELAY), In(DELAY));
        // The RPC falls between seq 5's target and its control.
        run.mark(Op::Block, sent(5) + DELTA / 2.0, 0.003);
        run.tick(5, if received { In(DELAY) } else { Lost }, In(DELAY));
        run.ticks(6..8, Lost, In(DELAY));
        run.mark(Op::Unblock, sent(8), 0.003);
        run.ticks(8..120, In(DELAY), In(DELAY));
        assert_same(run);
    }
}

#[test]
fn a_tick_lost_whole_at_the_leading_edge_is_the_first_loss() {
    // Seq 5's target and control both lost, 6 and 7 leak: block latency is
    // seq 5's send, and both leaks count. (The inferring exporter saw no
    // loss here, and hid the leak.)
    let mut run = Run::default();
    cycle(&mut run, |r| {
        r.tick(5, Lost, Lost);
        r.tick(6, In(DELAY), In(DELAY));
        r.tick(7, In(DELAY), In(DELAY));
    });
    let rows = assert_same(run);
    assert_eq!(latency(&rows, "block"), Some(0.0));
}

#[test]
fn a_lost_control_does_not_lose_the_block_latency() {
    // Seq 5 lost whole, then the block holds: the latency is still judged
    // (the inferring exporter needed seq 5's control to resolve it).
    let mut run = Run::default();
    cycle(&mut run, |r| {
        r.tick(5, Lost, Lost);
        r.tick(6, Lost, Lost);
        r.tick(7, Lost, In(DELAY));
    });
    let rows = assert_same(run);
    assert_eq!(latency(&rows, "block"), Some(0.0));
}

#[test]
fn an_unblock_waits_for_a_block_mark_that_may_end_its_window() {
    // An unblock, then the next block's RPC within the same tick, marked
    // 0.2 s late; seq 8, the first probe after both, delivered. The report:
    // the unblock's window ends at the block and holds no probe, so it is
    // unresolved, not restored by seq 8. Live must not decide before the
    // block's mark could arrive.
    let mut run = Run::default();
    run.ticks(0..5, In(DELAY), In(DELAY));
    run.mark(Op::Block, sent(5), 0.003);
    run.ticks(5..8, Lost, In(DELAY));
    run.mark(Op::Unblock, sent(8) - 0.004, 0.001);
    run.mark(Op::Block, sent(8) - 0.002, 0.2);
    run.ticks(8..10, In(DELAY), In(DELAY));
    run.mark(Op::Unblock, sent(10), 0.21);
    run.ticks(10..120, In(DELAY), In(DELAY));
    let rows = assert_same(run);
    assert_eq!(rows.iter().filter(|r| r.latency.is_none()).count(), 2);
}

#[test]
fn reordered_controls_are_not_lost() {
    let mut run = Run::default();
    run.tick(0, In(DELAY), In(DELAY));
    run.tick(1, In(DELAY), In(0.05)); // arrives after seq 2's
    run.ticks(2..120, In(DELAY), In(DELAY));
    let (live, _) = run.live();
    assert_eq!(live.control_lost(TARGET), 0);
}

#[test]
fn a_long_streak_with_every_probe_lost_is_judged_exactly() {
    // 40 ticks (400 ms; 80 at the lab's 500/s) with target and control
    // both lost from the block on, then the block holding: no history of a
    // few ticks would place them.
    let mut run = Run::default();
    run.ticks(0..5, In(DELAY), In(DELAY));
    run.mark(Op::Block, sent(5), 0.003);
    run.ticks(5..45, Lost, Lost);
    run.tick(45, In(DELAY), In(DELAY)); // a leak
    run.ticks(46..60, Lost, In(DELAY));
    run.mark(Op::Unblock, sent(60), 0.003);
    run.ticks(60..63, Lost, Lost); // unblock takes effect at 63
    run.ticks(63..200, In(DELAY), In(DELAY));
    let rows = assert_same(run);
    assert_eq!(latency(&rows, "block"), Some(0.0));
    assert!(latency(&rows, "unblock").unwrap() > 3.0 * TICK);
}

#[test]
fn results_wait_for_a_lagging_sender_log() {
    // The sender's log reaches the exporter 2 s late: nothing is judged
    // until it does, and then exactly.
    let mut run = Run {
        send_log_lag: 2.0,
        ..Run::default()
    };
    cycle(&mut run, |r| {
        r.tick(5, Lost, In(DELAY));
        r.ticks(6..8, Lost, In(DELAY));
    });
    // Before the sender's log catches up, the receipts are held.
    let mut early = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
    let mut events: Vec<&(f64, Ev)> = run.events.iter().collect();
    events.sort_by(|a, b| a.0.total_cmp(&b.0));
    for (at, e) in events.iter().filter(|e| e.0 < sent(119)) {
        let _ = at;
        match e {
            Ev::Sent(l) => early.sent_line(l).unwrap(),
            Ev::Recv(l) => early.recv_line(l).unwrap(),
            Ev::Mark(op, t) => {
                let _ = early.mark(TARGET, *op, *t);
            }
        }
        early.advance();
    }
    assert!(early.rows().is_empty(), "judged without the sender's log");
    assert_eq!(early.pending()[&(TARGET.to_string(), "block")], 1);
    assert_same(run);
}

#[test]
fn a_mark_posted_after_settle_is_refused() {
    let mut live = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
    for q in 0..100 {
        let t = sent(q);
        live.sent_line(&format!(
            r#"{{"event":"sent","dst":"{TARGET}","seq":{q},"t":{t}}}"#
        ))
        .unwrap();
        live.recv_line(&format!(
            r#"{{"event":"recv","dst":"{TARGET}","seq":{q},"t_sent":{t},"t":{}}}"#,
            t + DELAY
        ))
        .unwrap();
    }
    assert_eq!(live.mark(TARGET, Op::Block, sent(10)), Err(MarkError::Late));
    assert_eq!(live.late_marks(), 1);
    assert_eq!(live.mark(TARGET, Op::Block, sent(90)), Ok(()));
    assert_eq!(
        live.mark("192.0.2.1", Op::Block, sent(95)),
        Err(MarkError::NotATarget)
    );
}

#[test]
fn a_receipt_later_than_settle_is_counted_not_applied() {
    let mut run = Run::default();
    cycle(&mut run, |r| {
        r.tick(5, In(DELAY), In(DELAY));
        r.tick(6, Lost, In(DELAY));
        r.tick(7, In(SETTLE + 0.1), In(DELAY));
    });
    let (live, run) = run.live();
    let (s, r) = run.logs();
    let want = offline(&s, &r, &run.marks, SETTLE);
    // Seq 7, received 0.6 s after its send, arrived after its fate was final
    // (`settle` 0.5 s): neither judgement applies it, and both count it.
    assert_eq!(live.delivered_after_block(TARGET), 0);
    assert_eq!(live.late_receipts(), 1);
    assert_eq!(want.late_receipts, 1);
    assert_agree(&live, &want);
}

/// A line that is not a record is skipped and counted by both judgements;
/// it does not stop either (offline used to refuse the whole run).
#[test]
fn a_bad_line_is_skipped_and_counted_alike() {
    let mut run = Run::default();
    cycle(&mut run, |r| r.ticks(5..8, Lost, In(DELAY)));
    let (s, r) = run.logs();
    let want = offline(&s, &r, &run.marks, SETTLE);
    let (bad_s, bad_r) = (
        format!("not json\n{s}"),
        format!("{{\"event\":\"mystery\",\"t\":1}}\n{r}"),
    );
    let got = offline(&bad_s, &bad_r, &run.marks, SETTLE);
    assert_eq!(got.bad_lines, 2);
    assert_eq!(got.rows, want.rows);
    assert_eq!(got.lost, want.lost);
    let mut live = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
    for (dst, op, t) in &run.marks {
        live.mark(dst, *op, *t).unwrap();
    }
    for l in bad_s.lines() {
        let _ = live.sent_line(l);
    }
    for l in bad_r.lines() {
        let _ = live.recv_line(l);
    }
    live.advance();
    assert_eq!(live.bad_lines(), 2);
    assert_agree(&live, &got);
}

/// A sink record rejected while it was held (the sender's log behind it)
/// is skipped and counted when its turn comes; the receipts held behind it
/// are applied, as offline applies them. The sender's stop releases the
/// last receipts in one drain, a bad record among them, and nothing drains
/// them again. (The drain used to stop at the bad record, and the receipts
/// behind it stayed held for good: 2 held where offline held none.)
#[test]
fn a_rejected_record_among_held_receipts_does_not_hold_the_rest() {
    let mut run = Run {
        send_log_lag: 0.05, // the sender's log is 50 ms behind
        ..Run::default()
    };
    // An incomplete receipt (no seq) ahead of tick `q`'s receipts.
    let bad = |run: &mut Run, q: u64| {
        let t = sent(q) + DELAY / 2.0;
        let l = format!(r#"{{"event":"recv","dst":"{TARGET}","t":{t}}}"#);
        run.recv.push((t, l.clone()));
        run.events.push((t, Ev::Recv(l)));
    };
    run.ticks(0..5, In(DELAY), In(DELAY));
    bad(&mut run, 5);
    run.ticks(5..119, In(DELAY), In(DELAY));
    bad(&mut run, 119);
    run.tick(119, In(DELAY), In(DELAY));
    let stop = format!(r#"{{"event":"stop","t":{}}}"#, sent(120));
    run.sent.push(stop.clone());
    run.events
        .push((sent(120) + run.send_log_lag, Ev::Sent(stop)));
    let (live, run) = run.live();
    let (s, r) = run.logs();
    let want = offline(&s, &r, &[], SETTLE);
    assert_eq!(want.bad_lines, 2);
    // Every good receipt applied, in both: the sender stopped, none held.
    assert_eq!(want.held, 0);
    assert_eq!(live.held_receipts(), 0);
    assert_eq!(want.lost[CONTROL], 0);
    assert_agree(&live, &want);
}

/// Logs as copied while they are written: the sink's log cut part-way, the
/// sender's running on. Every probe sent in the last `settle` before the cut
/// is not final yet: it is counted so, never as lost, by both judgements
/// alike, at every cut.
#[test]
fn a_snapshot_mid_run_is_judged_as_live_judges_it_then() {
    let mut run = Run::default();
    cycle(&mut run, |r| {
        r.tick(5, In(DELAY), In(DELAY));
        r.tick(6, Lost, In(DELAY));
        r.tick(7, Lost, In(DELAY));
    });
    let (s, r) = run.logs();
    let recv: Vec<&str> = r.lines().collect();
    for cut in (1..recv.len()).step_by(7) {
        let r_cut = recv[..cut].join("\n") + "\n";
        let mut live = Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE);
        // Marks first, as a restarted exporter replays them.
        for (dst, op, t) in &run.marks {
            live.mark(dst, *op, *t).unwrap();
        }
        for l in s.lines() {
            live.sent_line(l).unwrap();
        }
        for l in r_cut.lines() {
            live.recv_line(l).unwrap();
        }
        live.advance();
        let want = offline(&s, &r_cut, &run.marks, SETTLE);
        assert_eq!(want.lost[CONTROL], 0, "cut {cut}: {want:?}");
        assert_agree(&live, &want);
    }
    // At the cut where most is unseen, much is not final, and none is lost.
    let want = offline(
        &s,
        &(recv[..recv.len() / 2].join("\n") + "\n"),
        &run.marks,
        SETTLE,
    );
    assert!(want.not_final[CONTROL] > 0, "{want:?}");
    assert_eq!(want.lost[CONTROL], 0);
}

/// A deterministic generator (no dependency): xorshift64*.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        #[allow(clippy::cast_precision_loss)]
        let x = (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64;
        x / 9_007_199_254_740_992.0 // 2^53
    }
    fn below(&mut self, n: u64) -> u64 {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let k = (self.next() * n as f64) as u64;
        k
    }
}

#[test]
fn random_streams_judge_as_the_report_does() {
    // Losses of either probe in runs of any length, leaks, reordering and
    // late receipts (all within settle), straddling RPCs, late marks.
    for seed in 1..=300_u64 {
        let mut g = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut run = Run::default();
        let n = 150 + g.below(150);
        let mut windows = Vec::new();
        let mut k = 3 + g.below(10);
        while k + 40 < n && windows.len() < 4 {
            let len = 1 + g.below(25);
            windows.push((k, k + len));
            k += len + 2 + g.below(25);
        }
        let at = |q: u64, g: &mut Rng| match g.below(4) {
            0 => sent(q) + DELTA / 2.0, // straddles the tick
            1 => sent(q),
            _ => sent(q) + g.next() * TICK,
        };
        let mut rpcs = Vec::new();
        // Marks arrive in the order they were made (the driver posts each
        // before its next RPC), each up to 0.2 s after its t.
        let mut posted = 0.0_f64;
        for &(a, b) in &windows {
            let (ta, tb) = (at(a, &mut g), at(b, &mut g));
            rpcs.push((ta, tb));
            for (op, t) in [(Op::Block, ta), (Op::Unblock, tb)] {
                posted = posted.max(t + 0.002 + g.next() * 0.2);
                run.mark(op, t, posted - t);
            }
        }
        let mut streak = 0;
        for q in 0..n {
            let t = sent(q);
            let blocked = rpcs.iter().any(|&(a, b)| t >= a + 0.01 && t < b + 0.01);
            if streak == 0 && g.below(40) == 0 {
                streak = 1 + g.below(30); // everything lost for a while
            }
            let delay = |g: &mut Rng| {
                if g.below(25) == 0 {
                    In(0.05 + g.next() * 0.3) // late, within settle
                } else {
                    In(0.0001 + g.next() * 0.0003)
                }
            };
            let (tf, cf) = if streak > 0 && q + 40 < n {
                streak -= 1;
                (Lost, Lost)
            } else {
                let tf = if blocked && g.below(20) != 0 || g.below(30) == 0 {
                    Lost
                } else {
                    delay(&mut g)
                };
                let cf = if g.below(30) == 0 && q + 40 < n {
                    Lost
                } else {
                    delay(&mut g)
                };
                (tf, cf)
            };
            run.tick(q, tf, cf);
        }
        // Clean ticks after, so every window is final.
        for q in n..n + 100 {
            run.tick(q, In(DELAY), In(DELAY));
        }
        // Mid-run, as a snapshot of the logs then: the same judgement.
        let cut = sent(g.below(n)) + g.next() * TICK;
        let (at_live, at_sent, at_recv, at_marks) = run.at(cut);
        assert_agree(&at_live, &offline(&at_sent, &at_recv, &at_marks, SETTLE));
        assert_same(run);
    }
}

/// A sender and sink fed straight into a `Live` (and kept as logs, for
/// [`offline`]), one tick at a time, at `LONG_TICK`: an hour is 36 000
/// ticks.
struct Long {
    live: Live,
    sent: String,
    recv: String,
    marks: Vec<(String, Op, f64)>,
    q: u64,
    /// The most probes held, and the most probes looked at by one advance.
    max_kept: usize,
    max_scan: u64,
    /// The most looked at by the advance after a mark: a new window catching
    /// up with the probes held.
    max_catch_up: u64,
    marked: bool,
}

const LONG_TICK: f64 = 0.1;

impl Long {
    fn new() -> Self {
        Long {
            live: Live::new(&[(TARGET.into(), CONTROL.into())], SETTLE),
            sent: String::new(),
            recv: String::new(),
            marks: Vec::new(),
            q: 0,
            max_kept: 0,
            max_scan: 0,
            max_catch_up: 0,
            marked: false,
        }
    }

    fn now(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let k = self.q as f64;
        T0 + k * LONG_TICK
    }

    /// `count` ticks; the target's probes delivered or not.
    fn ticks(&mut self, count: u64, target_delivered: bool) {
        for _ in 0..count {
            let t = self.now();
            for (dst, delivered) in [(TARGET, target_delivered), (CONTROL, true)] {
                let q = self.q;
                let line = format!(r#"{{"event":"sent","dst":"{dst}","seq":{q},"t":{t}}}"#);
                self.live.sent_line(&line).unwrap();
                self.sent += &line;
                self.sent.push('\n');
                if delivered {
                    let r = format!(
                        r#"{{"event":"recv","dst":"{dst}","seq":{q},"t_sent":{t},"t":{}}}"#,
                        t + DELAY
                    );
                    self.live.recv_line(&r).unwrap();
                    self.recv += &r;
                    self.recv.push('\n');
                }
            }
            let before = self.live.scanned();
            self.live.advance();
            let looked = self.live.scanned() - before;
            if std::mem::take(&mut self.marked) {
                self.max_catch_up = self.max_catch_up.max(looked);
            } else {
                self.max_scan = self.max_scan.max(looked);
            }
            self.max_kept = self.max_kept.max(self.live.kept());
            self.q += 1;
        }
    }

    /// A mark at the latest send, posted at once.
    fn mark(&mut self, op: Op) {
        let t = self.now() - LONG_TICK / 2.0;
        self.live.mark(TARGET, op, t).unwrap();
        self.marks.push((TARGET.into(), op, t));
        self.marked = true;
    }

    fn assert_agree(&self) {
        assert_agree(
            &self.live,
            &offline(&self.sent, &self.recv, &self.marks, SETTLE),
        );
    }
}

/// An hour-long block (every target probe lost) and a ten-minute unblock
/// that never restores: what is held stays within `keep` (60 s) of probes
/// plus those not final, and each advance looks at the probes newly final,
/// not at the window, whatever its length. The windows, closed after most
/// of their probes were forgotten, are judged as offline judges the whole
/// logs. (With windows pinning every probe since their start, an hour held
/// 36 000 target probes.)
#[test]
fn hour_long_windows_hold_bounded_state_and_judge_as_offline() {
    let mut run = Long::new();
    run.ticks(20, true);
    run.mark(Op::Block);
    run.ticks(36_000, false);
    // 2 destinations × (keep 60 s + settle 0.5 s) / 0.1 s tick, and a tick's slack.
    let bound = 2 * 605 + 4;
    assert!(run.max_kept <= bound, "{} > {bound}", run.max_kept);
    assert!(run.max_scan <= 16, "an advance looked at {}", run.max_scan);
    // The block closes; the unblock never restores, then is closed by the
    // next block, unresolved; the last unblock restores.
    run.mark(Op::Unblock);
    run.ticks(6_000, false);
    run.mark(Op::Block);
    run.ticks(20, false);
    run.mark(Op::Unblock);
    run.ticks(100, true);
    assert!(run.max_kept <= bound, "{} > {bound}", run.max_kept);
    assert!(run.max_scan <= 16, "an advance looked at {}", run.max_scan);
    // A new window catches up with the probes held: bounded by them, not by
    // how long anything has been open.
    assert!(
        run.max_catch_up <= bound as u64,
        "a mark's advance looked at {}",
        run.max_catch_up
    );
    assert!(run.live.pending().values().all(|&n| n == 0));
    let rows = run.live.rows();
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(
        rows.iter()
            .any(|r| r.op == "unblock" && r.latency.is_none())
    );
    eprintln!(
        "kept <= {}, scan <= {}, catch-up <= {}",
        run.max_kept, run.max_scan, run.max_catch_up
    );
    run.assert_agree();
}
