//! `pathvector-lab probe-exporter`: [`crate::live`] over files and HTTP.
//!
//! It tails `sent.log` (the sender's log) and `recv.log` (the sink's) in a
//! directory the lab's source and sink containers write through a bind mount,
//! and serves, on every `--listen` address (port 0: any free port; once all
//! are bound it writes one JSON line to stdout, `{"listening": [the
//! addresses bound], "pid"}`):
//!
//! - `GET /healthz`: `{"pid"}`, so a client can tell it reached this process.
//! - `GET /metrics`: the Prometheus exposition ([`Live::render`], and the
//!   exporter's own health below).
//! - `GET /cycles?since=<epoch s>`: the judged marks made since then, as JSON
//!   (`latency` null: unresolved). 503, with the reason, while the run cannot
//!   be judged (below).
//! - `POST /mark` `{"dst", "op": "block"|"unblock", "t"}`: a mark. 409 if it
//!   is late, 400 if malformed or not a target, 503 (retry) unless the run
//!   `sent.log` holds, checked at acceptance, is the run read: before the
//!   sender's first line, after a redeploy the exporter has not read yet, or
//!   while the run cannot be judged. A mark is accepted only once it is
//!   written and synced to `marks.log`; if that fails it is answered 500,
//!   counted (`pv_lab_probe_mark_persist_failures_total`) and not applied. So
//!   `probe-judge` judges the same marks offline, and a restarted exporter
//!   replays them.
//!
//! A run is identified by its content, not by when the exporter looked: its
//! id ([`run_id`]) is a hash of the first line of `sent.log`, the sender's
//! start line (which carries its start time). Every mark in `marks.log`
//! carries the id of the run it was made in, and only marks of the run
//! `sent.log` holds are replayed or judged; `marks.log` keeps the others. A
//! log whose first line changes, or that shrinks, is a new run: the judgement
//! starts over from both logs. [`generation`] is the one test of this, for the
//! log reader and for `/mark` alike.
//!
//! Errors are not defaulted away. A run is judged only once its marks are
//! replayed: if `marks.log` exists but cannot be read, or holds a line that is
//! not a mark, or a mark that cannot be replayed, the run is not judged
//! (`pv_lab_probe_ready` 0, `pv_lab_probe_marks_read_failures_total`, the
//! reason on stderr and in the 503s), and the read is retried every poll, so
//! restoring the file recovers without a restart. A log that cannot be read
//! is retried every poll with nothing of it consumed
//! (`pv_lab_probe_log_read_failures_total`); results wait meanwhile. Lab
//! only: no authentication.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::live::{Live, MarkError, Op};

#[derive(Clone)]
pub struct Options {
    pub dir: PathBuf,
    pub listen: Vec<SocketAddr>,
    pub pairs: Vec<(String, String)>,
    pub settle: f64,
    /// Time between reads of the logs.
    pub poll: Duration,
}

/// Now, in epoch seconds; NaN if the clock is before the epoch (it is used
/// only for the log lag gauges, which then show NaN).
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(f64::NAN, |d| d.as_secs_f64())
}

/// The id of the run whose sender log starts with `first_line`: its 64-bit
/// FNV-1a hash, in hex (stable across builds, unlike `std`'s hasher).
#[must_use]
pub fn run_id(first_line: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in first_line.trim().bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Bytes read from a log per step.
const CHUNK: u64 = 4 << 20;

/// What a log file is now, against what has been read of it.
#[derive(Debug, PartialEq, Eq)]
pub enum Generation {
    /// Not the file that was read: shorter than what was read of it, or gone.
    Replaced,
    /// No complete first line yet (or no file, and nothing read).
    Unknown,
    /// The id ([`run_id`]) of its first line.
    Run(String),
    /// It cannot be told: the file could not be read.
    Unreadable(String),
}

/// The generation of the file at `path`, of which `consumed` bytes were
/// read. The one test of which run a log holds: the log reader and `/mark`
/// both use it.
#[must_use]
pub fn generation(path: &Path, consumed: u64) -> Generation {
    let unreadable = |e: std::io::Error| Generation::Unreadable(format!("{}: {e}", path.display()));
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return if consumed > 0 {
                Generation::Replaced
            } else {
                Generation::Unknown
            };
        }
        Err(e) => return unreadable(e),
    };
    match f.metadata() {
        Ok(m) if m.len() < consumed => return Generation::Replaced,
        Ok(_) => {}
        Err(e) => return unreadable(e),
    }
    let mut first = Vec::new();
    match BufReader::new(f.take(CHUNK)).read_until(b'\n', &mut first) {
        Ok(_) if first.ends_with(b"\n") => {
            Generation::Run(run_id(&String::from_utf8_lossy(&first)))
        }
        Ok(_) => Generation::Unknown,
        Err(e) => unreadable(e),
    }
}

/// New complete lines of a growing file.
struct Tail {
    path: PathBuf,
    pos: u64,
    partial: Vec<u8>,
    /// The id of the first line read, once read.
    run: Option<String>,
}

impl Tail {
    fn new(path: PathBuf) -> Self {
        Tail {
            path,
            pos: 0,
            partial: Vec::new(),
            run: None,
        }
    }

    /// Whether the file is no longer the one read (see [`generation`]).
    ///
    /// # Errors
    ///
    /// If that cannot be told.
    fn replaced(&self) -> Result<bool, String> {
        match (generation(&self.path, self.pos), &self.run) {
            (Generation::Unreadable(e), _) => Err(e),
            (Generation::Run(now), Some(read)) => Ok(now != *read),
            // Gone or shorter; or a first line read that is no longer there.
            (Generation::Replaced, _) | (Generation::Unknown, Some(_)) => Ok(true),
            (_, None) => Ok(false),
        }
    }

    /// The next complete lines (a line that is not UTF-8 is an `Err`). They
    /// may be of a file that replaced the one read: [`Tail::replaced`] after
    /// the read says so. No file yet is no lines.
    ///
    /// # Errors
    ///
    /// If the file cannot be read; nothing of it is consumed.
    fn read(&mut self) -> Result<Vec<Result<String, String>>, String> {
        let err = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(err(e)),
        };
        // At most CHUNK per read, so a long backlog (a restart) is taken in
        // steps and the lock is never held for long.
        let mut buf = Vec::new();
        f.seek(SeekFrom::Start(self.pos)).map_err(err)?;
        f.take(CHUNK).read_to_end(&mut buf).map_err(err)?;
        self.pos += buf.len() as u64;
        self.partial.extend_from_slice(&buf);
        let Some(end) = self.partial.iter().rposition(|&b| b == b'\n') else {
            return Ok(Vec::new());
        };
        let rest = self.partial.split_off(end + 1);
        let whole = std::mem::replace(&mut self.partial, rest);
        if self.run.is_none() {
            // Nothing was taken before: `whole` starts the file.
            self.run = whole
                .split(|&b| b == b'\n')
                .next()
                .map(|l| run_id(&String::from_utf8_lossy(l)));
        }
        Ok(whole
            .split(|&b| b == b'\n')
            .filter(|l| !l.trim_ascii().is_empty())
            .map(|l| {
                std::str::from_utf8(l)
                    .map(|s| s.trim().to_string())
                    .map_err(|e| format!("{}: line not UTF-8: {e}", self.path.display()))
            })
            .collect())
    }
}

/// Everything the log reader and the HTTP handlers share, under one lock.
struct State {
    o: Options,
    live: Live,
    marks: PathBuf,
    sent: Tail,
    recv: Tail,
    /// The current run's id, once its marks are replayed: `sent`'s run.
    run: Option<String>,
    /// Why the run `sent.log` holds cannot be judged, while it cannot.
    blocked: Option<String>,
    /// The last problem written to stderr (each is written once).
    noted: Option<String>,
    errors: u64,
    persist_failures: u64,
    marks_read_failures: u64,
    /// sent.log, recv.log.
    log_read_failures: [u64; 2],
    http_errors: u64,
}

/// Why `marks.log` could not be replayed into a run.
fn replay(live: &mut Live, marks: &Path, run: &str) -> Result<usize, String> {
    let marks = load_marks(marks, run)?;
    for (dst, op, t) in &marks {
        live.mark(dst, *op, *t).map_err(|e| {
            format!("marks.log: the mark of {dst} at {t} cannot be replayed: {e:?}")
        })?;
    }
    Ok(marks.len())
}

impl State {
    fn new(o: &Options) -> Self {
        State {
            o: o.clone(),
            live: Live::new(&o.pairs, o.settle),
            marks: o.dir.join("marks.log"),
            sent: Tail::new(o.dir.join("sent.log")),
            recv: Tail::new(o.dir.join("recv.log")),
            run: None,
            blocked: None,
            noted: None,
            errors: 0,
            persist_failures: 0,
            marks_read_failures: 0,
            log_read_failures: [0; 2],
            http_errors: 0,
        }
    }

    /// Writes a problem to stderr, once until another is noted.
    fn note(&mut self, msg: String) {
        if self.noted.as_ref() != Some(&msg) {
            eprintln!("probe-exporter: {msg}");
            self.noted = Some(msg);
        }
    }

    /// The run marks are accepted for now: the run read, if `sent.log` is
    /// still that run (checked against the file, not the last read).
    ///
    /// # Errors
    ///
    /// Why there is none: the reason the run cannot be judged, or that
    /// `sent.log` is not (or no longer) the run read.
    fn current_run(&self) -> Result<String, String> {
        if let Some(why) = &self.blocked {
            return Err(format!("the run cannot be judged: {why}\n"));
        }
        let not_read = || "the run sent.log holds is not read yet; retry\n".to_string();
        let run = self.run.clone().ok_or_else(not_read)?;
        match self.sent.replaced() {
            Ok(false) => Ok(run),
            Ok(true) => Err(not_read()),
            Err(e) => Err(format!("sent.log cannot be checked: {e}\n")),
        }
    }

    /// Starts the judgement over: nothing read, no run.
    fn reset(&mut self) {
        self.live = Live::new(&self.o.pairs, self.o.settle);
        self.sent = Tail::new(self.o.dir.join("sent.log"));
        self.recv = Tail::new(self.o.dir.join("recv.log"));
        self.run = None;
        self.blocked = None;
    }

    /// One step of the log reader.
    fn poll(&mut self) {
        if self.run.is_none() {
            // A run is judged only once its marks are replayed, before any of
            // its logs is read (a replayed mark meets the state it was
            // accepted against).
            match generation(&self.sent.path, 0) {
                Generation::Run(run) => {
                    if let Err(e) = replay(&mut self.live, &self.marks, &run) {
                        self.marks_read_failures += 1;
                        self.live = Live::new(&self.o.pairs, self.o.settle);
                        self.note(format!("run {run} not judged: {e}"));
                        self.blocked = Some(e);
                        return;
                    }
                    self.note(format!("run {run}"));
                    self.blocked = None;
                    self.run = Some(run);
                }
                Generation::Unreadable(e) => {
                    self.log_read_failures[0] += 1;
                    self.note(e);
                    return;
                }
                Generation::Unknown | Generation::Replaced => return,
            }
        }
        let a = self.sent.read().unwrap_or_else(|e| {
            self.log_read_failures[0] += 1;
            self.note(e);
            Vec::new()
        });
        let b = self.recv.read().unwrap_or_else(|e| {
            self.log_read_failures[1] += 1;
            self.note(e);
            Vec::new()
        });
        // Checked after the read: lines read from a file that replaced the
        // one read are dropped with the rest. If it cannot be told, start
        // over too: judging again from the start is always correct.
        let replaced = match (self.sent.replaced(), self.recv.replaced()) {
            (Ok(s), Ok(r)) => s || r || (self.sent.run.is_some() && self.sent.run != self.run),
            (Err(e), _) | (_, Err(e)) => {
                self.note(e);
                true
            }
        };
        if replaced {
            self.note("a log was replaced: a new run, starting over".into());
            self.reset();
            return;
        }
        // A line Live rejects is counted by Live (`bad_lines`, including a
        // sink record rejected when its turn comes); one that is not UTF-8
        // never reaches it and is counted here.
        for l in a {
            match l {
                Ok(l) => {
                    let _counted_by_live = self.live.sent_line(&l);
                }
                Err(_) => self.errors += 1,
            }
        }
        for l in b {
            match l {
                Ok(l) => {
                    let _counted_by_live = self.live.recv_line(&l);
                }
                Err(_) => self.errors += 1,
            }
        }
        self.live.advance();
    }

    fn metrics(&self) -> String {
        let mut body = self.live.render(now());
        let [sent, recv] = self.log_read_failures;
        // Writing to a String cannot fail.
        let _ = write!(
            body,
            "# HELP pv_lab_probe_ready 1 while a run is judged: its marks replayed, its logs read.\n\
             # TYPE pv_lab_probe_ready gauge\n\
             pv_lab_probe_ready {}\n\
             # HELP pv_lab_probe_log_errors_total Log lines that did not parse (or were not UTF-8); skipped.\n\
             # TYPE pv_lab_probe_log_errors_total counter\n\
             pv_lab_probe_log_errors_total {}\n\
             # HELP pv_lab_probe_mark_persist_failures_total Marks refused because marks.log could not be written.\n\
             # TYPE pv_lab_probe_mark_persist_failures_total counter\n\
             pv_lab_probe_mark_persist_failures_total {}\n\
             # HELP pv_lab_probe_marks_read_failures_total Attempts to replay marks.log into a run that failed (the run is not judged; retried every poll).\n\
             # TYPE pv_lab_probe_marks_read_failures_total counter\n\
             pv_lab_probe_marks_read_failures_total {}\n\
             # HELP pv_lab_probe_log_read_failures_total Reads of a log that failed (nothing consumed; retried every poll).\n\
             # TYPE pv_lab_probe_log_read_failures_total counter\n\
             pv_lab_probe_log_read_failures_total{{log=\"sent\"}} {sent}\n\
             pv_lab_probe_log_read_failures_total{{log=\"recv\"}} {recv}\n\
             # HELP pv_lab_probe_http_errors_total Connections that failed to be accepted, read or answered.\n\
             # TYPE pv_lab_probe_http_errors_total counter\n\
             pv_lab_probe_http_errors_total {}\n",
            u8::from(self.run.is_some()),
            self.errors + self.live.bad_lines() as u64,
            self.persist_failures,
            self.marks_read_failures,
            self.http_errors,
        );
        body
    }
}

fn parse_op(s: &str) -> Option<Op> {
    match s {
        "block" => Some(Op::Block),
        "unblock" => Some(Op::Unblock),
        _ => None,
    }
}

/// The marks of run `run` in the `marks.log` at `path`: (dst, op, t), in
/// order. The one reader of `marks.log`, for the live replay and
/// `probe-judge` alike. No file is no marks (none were made); lines of other
/// runs (or with no run) are skipped.
///
/// # Errors
///
/// If the file exists but cannot be read, or on a line that is not a mark.
pub fn load_marks(path: &Path, run: &str) -> Result<Vec<(String, Op, f64)>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    read_marks(&text, run)
}

fn read_marks(text: &str, run: &str) -> Result<Vec<(String, Op, f64)>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("marks line {}: {e}", n + 1))?;
        let (Some(dst), Some(op), Some(t)) = (
            v["dst"].as_str(),
            v["op"].as_str().and_then(parse_op),
            v["t"].as_f64(),
        ) else {
            return Err(format!("marks line {}: not a mark", n + 1));
        };
        if v["run"].as_str() == Some(run) {
            out.push((dst.to_string(), op, t));
        }
    }
    Ok(out)
}

/// A mark that `marks.log` does not hold.
enum PersistError {
    /// Not written; the file is as it was.
    Clean(std::io::Error),
    /// Not written, and the file could not be cut back: it may end in a torn
    /// line.
    Torn(String),
}

/// Appends `line` to `path` and syncs it; on failure, cuts the file back to
/// its length before.
fn persist(path: &Path, line: &str) -> Result<(), PersistError> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(PersistError::Clean)?;
    let before = f.metadata().map_err(PersistError::Clean)?.len();
    match writeln!(f, "{line}").and_then(|()| f.sync_data()) {
        Ok(()) => Ok(()),
        Err(e) => match f.set_len(before) {
            Ok(()) => Err(PersistError::Clean(e)),
            Err(cut) => Err(PersistError::Torn(format!(
                "{e}; cutting it back failed too ({cut})"
            ))),
        },
    }
}

/// Runs the exporter until the process is killed.
///
/// # Errors
///
/// If a listener cannot be bound.
///
/// # Panics
///
/// If the state's lock is poisoned (a thread panicked holding it).
pub fn run(o: &Options) -> Result<(), String> {
    let state = Arc::new(Mutex::new(State::new(o)));
    let mut bound = Vec::new();
    let mut listeners = Vec::new();
    for addr in &o.listen {
        let l = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        bound.push(
            l.local_addr()
                .map_err(|e| format!("bind {addr}: {e}"))?
                .to_string(),
        );
        listeners.push(l);
    }
    // Every listener is bound (and accepting into its backlog): say where,
    // once, on stdout, as the addresses actually bound (port 0 is given one).
    let ready = serde_json::json!({"listening": bound, "pid": std::process::id()});
    let mut out = std::io::stdout().lock();
    writeln!(out, "{ready}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))?;
    drop(out);
    for l in listeners {
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let st = Arc::clone(&st);
                // A failed connection fails only its own request: counted.
                match conn {
                    Ok(conn) => {
                        std::thread::spawn(move || {
                            if serve(&conn, &st).is_err() {
                                st.lock().expect("state lock").http_errors += 1;
                            }
                        });
                    }
                    Err(_) => st.lock().expect("state lock").http_errors += 1,
                }
            }
        });
    }
    eprintln!(
        "probe-exporter: tailing {} on {:?}",
        o.dir.display(),
        o.listen
    );
    loop {
        // All under the lock, so `/mark` sees either the old run or the new
        // one read, never a read in between.
        state.lock().expect("state lock").poll();
        std::thread::sleep(o.poll);
    }
}

fn reply(mut c: &TcpStream, code: u16, ctype: &str, body: &str) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Content Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    write!(
        c,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Accepts a mark: admitted, then persisted, then applied; a mark that is
/// not persisted is not applied. It is accepted only for the run `sent.log`
/// holds when it is checked, before the write and again after it: if the
/// file is not (or no longer) the run read, or the run cannot be judged, the
/// answer is 503 and the poster retries. Returns the HTTP status and body.
fn accept_mark(st: &mut State, dst: &str, op: Op, op_name: &str, t: f64) -> (u16, String) {
    let run = match st.current_run() {
        Ok(run) => run,
        Err(why) => return (503, why),
    };
    match st.live.admit_mark(dst, t) {
        Err(MarkError::NotATarget) => (400, format!("{dst} is not a target\n")),
        Err(MarkError::Late) => (
            409,
            "late mark: posted more than --settle after its t\n".into(),
        ),
        Ok(()) => {
            let line = serde_json::json!({"run": run, "dst": dst, "op": op_name, "t": t});
            match persist(&st.marks, &line.to_string()) {
                Ok(()) => {}
                Err(PersistError::Clean(e)) => {
                    st.persist_failures += 1;
                    return (500, format!("mark not kept ({e}); not applied\n"));
                }
                Err(PersistError::Torn(e)) => {
                    // marks.log may now end in a torn line: the run is judged
                    // again only once marks.log reads clean.
                    st.persist_failures += 1;
                    st.reset();
                    st.note(format!("marks.log may be torn: {e}"));
                    return (500, format!("mark not kept ({e}); not applied\n"));
                }
            }
            // Replaced while written: kept under a run that is gone, so
            // never judged; the poster retries for the new one.
            match st.current_run() {
                Ok(now) if now == run => {}
                Ok(_) => return (503, "sent.log was replaced; retry\n".into()),
                Err(why) => return (503, why),
            }
            // Admitted under the same lock: accepted.
            let applied = st.live.mark(dst, op, t);
            debug_assert!(applied.is_ok());
            (200, "{\"ok\":true}\n".into())
        }
    }
}

/// Largest `/mark` body read.
const MAX_BODY: usize = 4096;

fn serve(conn: &TcpStream, state: &Mutex<State>) -> std::io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut r = BufReader::new(conn);
    let mut first = String::new();
    r.read_line(&mut first)?;
    let mut len: Result<usize, String> = Ok(0);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v
                .trim()
                .parse()
                .map_err(|e| format!("bad Content-Length: {e}\n"));
        }
    }
    let mut parts = first.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/healthz") => {
            // Who answers: a test checks it is the process it started.
            let body = format!("{{\"pid\":{}}}\n", std::process::id());
            reply(conn, 200, "application/json", &body)
        }
        ("GET", "/metrics") => {
            let body = state.lock().expect("state lock").metrics();
            reply(conn, 200, "text/plain; version=0.0.4", &body)
        }
        ("GET", "/cycles") => {
            let since = match query.split('&').find_map(|kv| kv.strip_prefix("since=")) {
                None => 0.0,
                Some(v) => match v.parse::<f64>() {
                    Ok(s) => s,
                    Err(e) => return reply(conn, 400, "text/plain", &format!("bad since: {e}\n")),
                },
            };
            let st = state.lock().expect("state lock");
            if let Some(why) = &st.blocked {
                let msg = format!("the run cannot be judged: {why}\n");
                drop(st);
                return reply(conn, 503, "text/plain", &msg);
            }
            let body = serde_json::to_string(&st.live.cycles(since));
            drop(st);
            match body {
                Ok(b) => reply(conn, 200, "application/json", &b),
                Err(e) => reply(conn, 500, "text/plain", &format!("{e}\n")),
            }
        }
        ("POST", "/mark") => {
            let len = match len {
                Ok(n) if n <= MAX_BODY => n,
                Ok(_) => return reply(conn, 413, "text/plain", "mark too large\n"),
                Err(e) => return reply(conn, 400, "text/plain", &e),
            };
            let mut body = vec![0; len];
            r.read_exact(&mut body)?;
            let v: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => return reply(conn, 400, "text/plain", &format!("bad mark: {e}\n")),
            };
            let (Some(dst), Some(op_name), Some(t)) =
                (v["dst"].as_str(), v["op"].as_str(), v["t"].as_f64())
            else {
                return reply(conn, 400, "text/plain", "bad mark: want dst, op, t\n");
            };
            let Some(op) = parse_op(op_name) else {
                return reply(
                    conn,
                    400,
                    "text/plain",
                    "bad mark: op is block or unblock\n",
                );
            };
            let mut st = state.lock().expect("state lock");
            let (code, msg) = accept_mark(&mut st, dst, op, op_name, t);
            drop(st);
            let ctype = if code == 200 {
                "application/json"
            } else {
                "text/plain"
            };
            reply(conn, code, ctype, &msg)
        }
        _ => reply(conn, 404, "text/plain", "not found\n"),
    }
}
