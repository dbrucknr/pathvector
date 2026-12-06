//! `lab/observe/burst.py cycles` against an exporter that refuses every mark
//! (HTTP 503 forever, as when `marks.log` cannot be replayed): it must stop
//! within its `--mark-deadline` with the exporter's reason, withdraw the
//! target's route it blocked, and exit non-zero, never retry for good with
//! the target blocked. Runs `python3` and a fake `pathvector` client (a shell
//! script recording its arguments); no lab needed.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const REASON: &str = "marks.log: line 3 is not a mark";

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pv-burst-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An exporter answering every request 503 with `REASON`. Returns its URL.
fn refusing_exporter() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; len];
            let _ = r.read_exact(&mut body);
            let _ = write!(
                s,
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{REASON}",
                REASON.len()
            );
        }
    });
    url
}

/// A fake `pathvector` client: appends its arguments to `calls`; fails a
/// withdraw when `fail_withdraw`.
fn fake_cli(dir: &Path, fail_withdraw: bool) -> PathBuf {
    let cli = dir.join("pathvector");
    let calls = dir.join("calls");
    let fail = if fail_withdraw {
        r#"case "$2" in withdraw) echo "speaker unreachable" >&2; exit 1;; esac"#
    } else {
        ""
    };
    std::fs::write(
        &cli,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\n{fail}\nexit 0\n",
            calls.display()
        ),
    )
    .unwrap();
    let mut p = std::fs::metadata(&cli).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut p, 0o755);
    std::fs::set_permissions(&cli, p).unwrap();
    cli
}

/// Runs `burst.py cycles` (one cycle, `--mark-deadline 1`); kills it at 30 s.
/// Returns (exit success, stderr, calls made, elapsed).
fn burst(dir: &Path, cli: &Path, url: &str) -> (bool, String, String, Duration) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/observe/burst.py");
    let t0 = Instant::now();
    let mut child = Command::new("python3")
        .arg(script)
        .args(["cycles", "--n", "1", "--hold", "0", "--gap", "0"])
        .args(["--mark-deadline", "1", "--dst", "203.0.113.10"])
        .env("PV_OBS_CLI", cli)
        .env("PV_OBS_PROBE_URL", url)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3");
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if t0.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("burst.py still running after 30 s: it retries the mark for good");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let elapsed = t0.elapsed();
    let mut err = String::new();
    child.stderr.unwrap().read_to_string(&mut err).unwrap();
    let calls = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
    (status.success(), err, calls, elapsed)
}

#[test]
fn a_mark_refused_for_good_stops_the_run_and_withdraws_the_block() {
    let dir = scratch("refused");
    let cli = fake_cli(&dir, false);
    let (ok, err, calls, elapsed) = burst(&dir, &cli, &refusing_exporter());
    assert!(!ok, "exit 0; stderr: {err}");
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    assert!(err.contains(REASON), "no reason in: {err}");
    assert!(err.contains("--mark-deadline"), "{err}");
    let calls: Vec<&str> = calls.lines().collect();
    assert_eq!(
        calls,
        [
            "route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666",
            "route withdraw 203.0.113.10/32",
        ],
        "stderr: {err}"
    );
    assert!(err.contains("withdrew 203.0.113.10/32"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_withdrawal_that_fails_is_reported() {
    let dir = scratch("withdraw-fails");
    let cli = fake_cli(&dir, true);
    let (ok, err, calls, _) = burst(&dir, &cli, &refusing_exporter());
    assert!(!ok);
    assert!(calls.contains("route withdraw 203.0.113.10/32"), "{calls}");
    assert!(err.contains("could not withdraw 203.0.113.10/32"), "{err}");
    assert!(err.contains("speaker unreachable"), "{err}");
    assert!(err.contains("may still be blocked"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}
