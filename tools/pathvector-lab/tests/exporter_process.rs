//! The probe exporter as a process (`pathvector-lab probe-exporter`): what
//! its files and HTTP endpoints do across runs and on a failing disk.
//!
//! `PV_LAB_EXPORTER_BIN` runs another build instead of this one (to show a
//! test fails on an earlier version). It must report the address it bound,
//! which builds up to 12c123e do not: those need the test helper of their
//! time.

#![allow(clippy::format_push_string)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TARGET: &str = "203.0.113.10";
const CONTROL: &str = "203.0.113.11";

struct Exporter {
    child: Child,
    /// The address the exporter reported it bound.
    addr: SocketAddr,
}

impl Drop for Exporter {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pv-exporter-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn start(dir: &Path) -> Exporter {
    start_polling(dir, 20)
}

/// An exporter that reads the logs every `poll_ms`.
///
/// It binds port 0 itself, and the test waits for its own report of the
/// address it bound (a line on stdout), then checks that address answers as
/// that process (`/healthz` gives its PID). No port is chosen by the test,
/// and nothing else that happens to accept a connection passes for it.
fn start_polling(dir: &Path, poll_ms: u64) -> Exporter {
    let bin = std::env::var("PV_LAB_EXPORTER_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_pathvector-lab").into());
    let mut child = Command::new(bin)
        .args(["probe-exporter", "--settle", "0.5", "--dir"])
        .arg(dir)
        .args(["--listen", "127.0.0.1:0"])
        .args(["--pair", &format!("{TARGET}={CONTROL}")])
        .args(["--poll-ms", &poll_ms.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = tx.send(BufReader::new(stdout).read_line(&mut line).map(|_| line));
    });
    let line = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the exporter reported no address in 10 s")
        .unwrap();
    let ready: serde_json::Value =
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    assert_eq!(ready["pid"].as_u64(), Some(u64::from(child.id())), "{line}");
    let addr: SocketAddr = ready["listening"][0].as_str().unwrap().parse().unwrap();
    identify(addr, child.id()).unwrap();
    Exporter { child, addr }
}

/// Whether `addr` answers as process `pid` does: its `/healthz`.
fn identify(addr: SocketAddr, pid: u32) -> Result<(), String> {
    let (code, body) = request(addr, "GET /healthz HTTP/1.1\r\n\r\n")?;
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("{addr}: {e}: {body:?}"))?;
    if code == 200 && v["pid"].as_u64() == Some(u64::from(pid)) {
        Ok(())
    } else {
        Err(format!("{addr} is not process {pid}: {code} {body}"))
    }
}

fn request(addr: SocketAddr, req: &str) -> Result<(u16, String), String> {
    let mut c = TcpStream::connect(addr).map_err(|e| format!("{addr}: {e}"))?;
    c.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = String::new();
    c.read_to_string(&mut out).map_err(|e| e.to_string())?;
    let code = out
        .get(9..12)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("{addr}: not HTTP: {out:?}"))?;
    let body = out.split_once("\r\n\r\n").map_or("", |b| b.1).to_string();
    Ok((code, body))
}

fn http(e: &Exporter, req: &str) -> (u16, String) {
    request(e.addr, req).unwrap()
}

#[test]
fn readiness_identifies_the_exporter_not_whatever_holds_the_port() {
    // Another process's listener on an address: it accepts, and even answers
    // /healthz, but as another PID.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = other.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut c in other.incoming().flatten() {
            let mut buf = [0; 1024];
            let _ = c.read(&mut buf);
            let body = "{\"pid\":1}\n";
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    assert!(identify(addr, std::process::id()).is_err());
    // And the exporter itself is identified (as `start` requires).
    let dir = scratch("identify");
    let e = start(&dir);
    assert!(identify(e.addr, e.child.id()).is_ok());
    assert!(identify(e.addr, e.child.id() + 1).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

fn mark(e: &Exporter, op: &str, t: f64) -> u16 {
    let body = format!(r#"{{"dst":"{TARGET}","op":"{op}","t":{t}}}"#);
    let req = format!(
        "POST /mark HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    http(e, &req).0
}

fn metric(e: &Exporter, name: &str) -> f64 {
    let (_, body) = http(e, "GET /metrics HTTP/1.1\r\n\r\n");
    body.lines()
        .filter(|l| l.starts_with(name) && !l.starts_with('#'))
        .filter_map(|l| l.rsplit_once(' ')?.1.parse::<f64>().ok())
        .sum()
}

/// A run's logs: the sender's start line at `t0`, then `n` ticks (target and
/// control every 10 ms, all delivered) and one more sent, with the sink's log
/// to match.
fn write_run(dir: &Path, t0: f64, n: u64) {
    write_logs(dir, t0, n, &|_, _| false, false);
}

/// As [`write_run`], but the probes `lost(dst, seq)` are not received, and a
/// `stopped` sender has written its stop line (no tick after the last).
#[allow(clippy::cast_precision_loss)]
fn write_logs(dir: &Path, t0: f64, n: u64, lost: &dyn Fn(&str, u64) -> bool, stopped: bool) {
    let mut sent = format!(
        "{{\"event\":\"start\",\"rate\":100,\"dsts\":[\"{TARGET}\",\"{CONTROL}\"],\"t\":{t0}}}\n"
    );
    let mut recv = format!("{{\"event\":\"start\",\"port\":9000,\"tcp_port\":9001,\"t\":{t0}}}\n");
    for q in 0..n {
        let t = t0 + 0.001 + q as f64 * 0.01;
        for dst in [TARGET, CONTROL] {
            sent.push_str(&format!(
                "{{\"event\":\"sent\",\"dst\":\"{dst}\",\"seq\":{q},\"t\":{t}}}\n"
            ));
            if !lost(dst, q) {
                recv.push_str(&format!(
                    "{{\"event\":\"recv\",\"dst\":\"{dst}\",\"seq\":{q},\"t_sent\":{t},\"t\":{}}}\n",
                    t + 0.0002
                ));
            }
        }
    }
    let t = t0 + 0.001 + n as f64 * 0.01;
    if stopped {
        sent.push_str(&format!("{{\"event\":\"stop\",\"t\":{t}}}\n"));
    } else {
        // The sender is still running: its next tick is sent, not yet
        // received.
        for dst in [TARGET, CONTROL] {
            sent.push_str(&format!(
                "{{\"event\":\"sent\",\"dst\":\"{dst}\",\"seq\":{n},\"t\":{t}}}\n"
            ));
        }
    }
    // Replaced whole (by rename), so the exporter never sees a log shrink: a
    // new run is told only by its first line.
    for (name, text) in [("sent.log", sent), ("recv.log", recv)] {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, dir.join(name)).unwrap();
    }
}

fn wait_for(e: &Exporter, name: &str, want: f64) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let v = metric(e, name);
        if (v - want).abs() < 1e-9 {
            return;
        }
        assert!(Instant::now() < until, "{name} = {v}, want {want}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn marks_of_an_earlier_run_are_not_judged_against_a_new_one() {
    let dir = scratch("runs");
    // Run 1: a block and an unblock marked.
    write_run(&dir, 1000.0, 100);
    {
        let e = start(&dir);
        wait_for(&e, "pv_lab_probe_received_total", 200.0);
        assert_eq!(mark(&e, "block", 1000.6), 200);
        assert_eq!(mark(&e, "unblock", 1000.8), 200);
        wait_for(&e, "pv_lab_probe_marks_total", 2.0);
    }
    // Redeploy: the source and sink start new logs (here already longer than
    // the old ones, so no shrink is ever seen); the exporter starts again.
    write_run(&dir, 5000.0, 300);
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_received_total", 600.0);
    assert_eq!(
        metric(&e, "pv_lab_probe_marks_total"),
        0.0,
        "run 1's marks replayed"
    );
    assert_eq!(metric(&e, "pv_lab_probe_pending"), 0.0);
    assert_eq!(metric(&e, "pv_lab_probe_unresolved_total"), 0.0);
    // And run 2's own marks are judged, live and offline (the report judges
    // run 2's marks alone).
    assert_eq!(mark(&e, "block", 5002.6), 200);
    assert_eq!(mark(&e, "unblock", 5002.8), 200);
    wait_for(&e, "pv_lab_probe_marks_total", 2.0);
    assert_judged(&e, &dir, 5000.0, &[5002.6, 5002.8]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Lets the run at `t0` go on (the same first line, longer) so its windows are final,
/// then requires the marks judged live (`/cycles`) and offline
/// (`probe-judge`) to be `want`'s.
fn assert_judged(e: &Exporter, dir: &Path, t0: f64, want: &[f64]) {
    write_run(dir, t0, 600);
    wait_for(e, "pv_lab_probe_received_total", 1200.0);
    wait_for(e, "pv_lab_probe_pending", 0.0);
    let (_, cycles) = http(e, "GET /cycles HTTP/1.1\r\n\r\n");
    let live: serde_json::Value = serde_json::from_str(&cycles).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pathvector-lab"))
        .args(["probe-judge", "--settle", "0.5", "--dir"])
        .arg(dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let offline: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ts = |rows: &serde_json::Value| -> Vec<f64> {
        rows.as_array()
            .unwrap()
            .iter()
            .map(|r| r["t"].as_f64().unwrap())
            .collect()
    };
    assert_eq!(ts(&live), want, "live");
    assert_eq!(ts(&offline["rows"]), want, "offline");
}

#[test]
fn a_mark_racing_a_new_run_waits_for_the_new_run() {
    let dir = scratch("race");
    write_run(&dir, 1000.0, 100);
    // Reads every 3 s: what follows happens between two reads.
    let e = start_polling(&dir, 3000);
    wait_for(&e, "pv_lab_probe_received_total", 200.0);
    // A redeploy replaces the logs, and a mark for the new run is posted
    // before the exporter has read them: it is not accepted yet (retryable).
    write_run(&dir, 5000.0, 300);
    assert_eq!(mark(&e, "block", 5002.6), 503);
    // Once the new run is read, the same mark is accepted.
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        match mark(&e, "block", 5002.6) {
            200 => break,
            503 => {}
            c => panic!("status {c}"),
        }
        assert!(Instant::now() < until, "never accepted");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(mark(&e, "unblock", 5002.8), 200);
    assert_judged(&e, &dir, 5000.0, &[5002.6, 5002.8]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mark_before_the_sender_has_started_is_refused() {
    let dir = scratch("no-run");
    let e = start(&dir);
    assert_eq!(mark(&e, "block", 1000.6), 503);
    assert_eq!(metric(&e, "pv_lab_probe_marks_total"), 0.0);
    assert!(!dir.join("marks.log").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_run_under_a_running_exporter_starts_the_judgement_over() {
    let dir = scratch("live-runs");
    write_run(&dir, 1000.0, 100);
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_received_total", 200.0);
    assert_eq!(mark(&e, "block", 1000.6), 200);
    wait_for(&e, "pv_lab_probe_marks_total", 1.0);
    // A new run whose logs are longer than the old ones by the next read.
    write_run(&dir, 5000.0, 300);
    wait_for(&e, "pv_lab_probe_received_total", 600.0);
    assert_eq!(metric(&e, "pv_lab_probe_marks_total"), 0.0);
    assert_eq!(metric(&e, "pv_lab_probe_pending"), 0.0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mark_that_cannot_be_kept_is_refused_and_not_applied() {
    let dir = scratch("persist");
    write_run(&dir, 1000.0, 100);
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_received_total", 200.0);
    // Then marks.log cannot be written: a directory stands in its place.
    std::fs::create_dir(dir.join("marks.log")).unwrap();
    let code = mark(&e, "block", 1000.6);
    assert!((500..600).contains(&code), "status {code}");
    assert_eq!(metric(&e, "pv_lab_probe_marks_total"), 0.0);
    assert_eq!(metric(&e, "pv_lab_probe_mark_persist_failures_total"), 1.0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits until `name` satisfies `ok`.
fn wait_until(e: &Exporter, name: &str, ok: impl Fn(f64) -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let v = metric(e, name);
        if ok(v) {
            return;
        }
        assert!(Instant::now() < until, "{name} = {v}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// marks.log holding a block and an unblock of the run in `dir`.
fn marks_of_run(dir: &Path) -> String {
    let sent = std::fs::read_to_string(dir.join("sent.log")).unwrap();
    let run = pathvector_lab::exporter::run_id(sent.lines().next().unwrap());
    format!(
        "{{\"run\":\"{run}\",\"dst\":\"{TARGET}\",\"op\":\"block\",\"t\":1000.6}}\n\
         {{\"run\":\"{run}\",\"dst\":\"{TARGET}\",\"op\":\"unblock\",\"t\":1000.8}}\n"
    )
}

/// `/cycles` until its body contains `what`.
fn cycles_until(e: &Exporter, what: &str) -> (u16, String) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, body) = http(e, "GET /cycles HTTP/1.1\r\n\r\n");
        if body.contains(what) {
            return (code, body);
        }
        assert!(Instant::now() < until, "{code} {body}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A run that is not judged: nothing read, `/cycles` and `/mark` 503 with
/// `reason`, and the failure counted.
fn assert_not_judged(e: &Exporter, reason: &str) {
    wait_until(e, "pv_lab_probe_marks_read_failures_total", |v| v >= 1.0);
    let (code, body) = cycles_until(e, reason);
    assert_eq!(code, 503, "{body}");
    assert_eq!(metric(e, "pv_lab_probe_ready"), 0.0);
    assert_eq!(metric(e, "pv_lab_probe_received_total"), 0.0);
    assert_eq!(mark(e, "block", 1000.95), 503);
}

#[test]
fn an_unreadable_marks_log_stops_the_run_until_it_reads() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("marks-unreadable");
    write_run(&dir, 1000.0, 100);
    let marks = dir.join("marks.log");
    std::fs::write(&marks, marks_of_run(&dir)).unwrap();
    std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o000)).unwrap();
    // As root, mode 000 does not stop a read: a directory in its place does.
    let as_root = std::fs::read(&marks).is_ok();
    if as_root {
        eprintln!("running as root: chmod 000 cannot make marks.log unreadable; using a directory");
        std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::rename(&marks, dir.join("marks.keep")).unwrap();
        std::fs::create_dir(&marks).unwrap();
    }
    let e = start(&dir);
    assert_not_judged(&e, "marks.log");
    // Access restored: the marks are replayed and judged, with no restart.
    if as_root {
        std::fs::remove_dir(&marks).unwrap();
        std::fs::rename(dir.join("marks.keep"), &marks).unwrap();
    } else {
        std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    wait_for(&e, "pv_lab_probe_ready", 1.0);
    wait_for(&e, "pv_lab_probe_marks_total", 2.0);
    assert_judged(&e, &dir, 1000.0, &[1000.6, 1000.8]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_marks_log_that_cannot_be_replayed_stops_the_run_until_it_can() {
    let dir = scratch("marks-bad");
    write_run(&dir, 1000.0, 100);
    let marks = dir.join("marks.log");
    std::fs::write(&marks, "not a mark\n").unwrap();
    let e = start(&dir);
    assert_not_judged(&e, "marks line 1");
    // A mark of this run for a destination that is not a target (the pairs
    // changed): replaying it would judge other marks than were accepted.
    let good = marks_of_run(&dir);
    std::fs::write(&marks, good.replace(TARGET, "198.51.100.1")).unwrap();
    assert_eq!(cycles_until(&e, "cannot be replayed").0, 503);
    std::fs::write(&marks, good).unwrap();
    wait_for(&e, "pv_lab_probe_ready", 1.0);
    assert_judged(&e, &dir, 1000.0, &[1000.6, 1000.8]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unreadable_sender_log_is_counted_and_read_once_it_can_be() {
    let dir = scratch("sent-unreadable");
    // A directory where sent.log should be: it opens, but cannot be read.
    std::fs::create_dir(dir.join("sent.log")).unwrap();
    let e = start(&dir);
    wait_until(&e, "pv_lab_probe_log_read_failures_total", |v| v >= 1.0);
    assert_eq!(metric(&e, "pv_lab_probe_ready"), 0.0);
    std::fs::remove_dir(dir.join("sent.log")).unwrap();
    write_run(&dir, 1000.0, 100);
    wait_for(&e, "pv_lab_probe_ready", 1.0);
    wait_for(&e, "pv_lab_probe_received_total", 200.0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_requests_are_refused_not_defaulted() {
    let dir = scratch("http");
    write_run(&dir, 1000.0, 100);
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_received_total", 200.0);
    // A `since` that is not a number is not "since 0".
    assert_eq!(
        http(&e, "GET /cycles?since=yesterday HTTP/1.1\r\n\r\n").0,
        400
    );
    // A Content-Length that is not a number is not 0.
    assert_eq!(
        http(&e, "POST /mark HTTP/1.1\r\nContent-Length: ten\r\n\r\n").0,
        400
    );
    // A body over the limit is refused, not cut.
    let big = "x".repeat(5000);
    let req = format!(
        "POST /mark HTTP/1.1\r\nContent-Length: {}\r\n\r\n{big}",
        big.len()
    );
    assert_eq!(http(&e, &req).0, 413);
    assert_eq!(metric(&e, "pv_lab_probe_marks_total"), 0.0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_with_no_marks_is_judged_offline_as_live() {
    let dir = scratch("no-marks");
    // Ten control probes lost mid-run; no mark is ever made, so marks.log is
    // never created (as in an export of such a run).
    write_logs(
        &dir,
        1000.0,
        300,
        &|dst, q| dst == CONTROL && (100..110).contains(&q),
        true,
    );
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_ready", 1.0);
    wait_for(&e, "pv_lab_probe_control_lost_total", 10.0);
    let (code, cycles) = http(&e, "GET /cycles HTTP/1.1\r\n\r\n");
    assert_eq!((code, cycles.trim()), (200, "[]"));
    assert!(!dir.join("marks.log").exists());
    let out = Command::new(env!("CARGO_BIN_EXE_pathvector-lab"))
        .args(["probe-judge", "--settle", "0.5", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let offline: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(offline["rows"], serde_json::json!([]));
    assert_eq!(offline["lost"][CONTROL], 10, "{offline}");
    assert_eq!(offline["lost"][TARGET], 0, "{offline}");
    // The same as live.
    assert_eq!(
        metric(&e, "pv_lab_probe_control_lost_total"),
        offline["lost"][CONTROL].as_f64().unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_export_taken_while_the_logs_grow_reports_no_false_losses() {
    // A lossless run, copied while the sender and sink still write: the
    // copy of the sink's log ends 40 receipts before the sender's log does.
    let dir = scratch("snapshot");
    write_logs(&dir, 1000.0, 300, &|_, _| false, false);
    let recv = std::fs::read_to_string(dir.join("recv.log")).unwrap();
    let lines: Vec<&str> = recv.lines().collect();
    let cut = lines[..lines.len() - 40].join("\n") + "\n";
    std::fs::write(dir.join("recv.log"), cut).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pathvector-lab"))
        .args(["probe-judge", "--settle", "0.5", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let offline: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // Nothing lost; the probes the copy cannot yet judge are said so.
    assert_eq!(offline["lost"][CONTROL], 0, "{offline}");
    assert_eq!(offline["lost"][TARGET], 0, "{offline}");
    assert!(
        offline["not_final"][CONTROL].as_u64().unwrap() > 20,
        "{offline}"
    );
    // Live, on the same logs, says the same.
    let e = start(&dir);
    wait_for(&e, "pv_lab_probe_ready", 1.0);
    wait_for(&e, "pv_lab_probe_received_total", f64::from(600 - 40));
    assert_eq!(metric(&e, "pv_lab_probe_control_lost_total"), 0.0);
    let _ = std::fs::remove_dir_all(&dir);
}
