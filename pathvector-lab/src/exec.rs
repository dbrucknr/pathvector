//! Running commands with a deadline.

use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::process::Command;

/// Seconds since the Unix epoch, from the host clock that every container of
/// the lab shares.
#[must_use]
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// A finished command.
#[derive(Debug, Clone)]
pub struct Output {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    #[must_use]
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Builds a command that is not in the runner's process group, so a Ctrl-C
/// at the terminal reaches the runner (which then tears down) and not every
/// child at once, and that is killed if its future is dropped.
#[must_use]
pub fn command(program: &str, args: &[&str]) -> Command {
    let mut c = Command::new(program);
    c.args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .process_group(0);
    c
}

/// Runs `program args` to completion within `timeout`. A timeout or a failure
/// to start is an error; a non-zero exit is returned for the caller to judge.
///
/// # Errors
///
/// When the command cannot be started or does not finish in time.
pub async fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    run_env(program, args, &[], timeout).await
}

/// [`run`] with extra environment variables.
///
/// # Errors
///
/// When the command cannot be started or does not finish in time.
pub async fn run_env(
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    timeout: Duration,
) -> Result<Output, String> {
    let mut c = command(program, args);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let child = c
        .spawn()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => Err(format!(
            "{program} {} did not finish within {timeout:?}",
            args.join(" ")
        )),
        Ok(Err(e)) => Err(format!("{program}: {e}")),
        Ok(Ok(o)) => Ok(Output {
            status: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
    }
}

/// Runs a command and requires exit status 0.
///
/// # Errors
///
/// When it cannot run, times out, or exits non-zero.
pub async fn run_ok(program: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    let o = run(program, args, timeout).await?;
    if o.success() {
        Ok(o)
    } else {
        Err(format!(
            "{program} {} exited {:?}: {}",
            args.join(" "),
            o.status,
            o.stderr.trim()
        ))
    }
}

/// `docker exec <container> <args>` within `timeout`, requiring status 0.
///
/// # Errors
///
/// As [`run_ok`].
pub async fn docker_exec(
    container: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output, String> {
    let mut all = vec!["exec", container];
    all.extend_from_slice(args);
    run_ok("docker", &all, timeout).await
}
