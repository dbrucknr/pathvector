//! `pathvector-lab`: deploys a containerlab topology, drives `pathvectord`
//! through its gRPC API, judges it from the receiving router and from
//! traffic, keeps the evidence, and always destroys the lab.
//!
//! Exit status: 0 when the run (or every control) passed, 1 otherwise.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use pathvector_lab::ceos::Ceos;
use pathvector_lab::evidence::RunDir;
use pathvector_lab::frr::Frr;
use pathvector_lab::lab::Lab;
use pathvector_lab::router::Receiver;
use pathvector_lab::scenario::{
    self, Control, Expect, Fault, Params, Run, Settings, describe_failures, judge_case,
};
use pathvector_lab::verdict::Failure;

#[derive(Parser)]
#[command(name = "pathvector-lab", about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// One run of the block-and-unblock scenario.
    Run {
        #[command(flatten)]
        common: Common,
        /// A deliberate defect the run must catch.
        #[arg(long, value_enum, default_value = "none")]
        control: Control,
        /// A fault injected into the harness, which must fail the run.
        #[arg(long, value_enum)]
        fault: Option<Fault>,
    },
    /// A passing run, then every negative control and harness fault, each of
    /// which must fail on its named assertion.
    Controls {
        #[command(flatten)]
        common: Common,
    },
    /// The observe lab's live probe judgement: tails the sender's and the
    /// sink's logs and serves block and unblock latency as Prometheus
    /// metrics (`lab/observe/README.md`).
    ProbeExporter {
        /// Directory holding sent.log and recv.log (and marks.log, written).
        #[arg(long)]
        dir: PathBuf,
        /// Address to serve /metrics, /cycles, /mark and /healthz on;
        /// repeatable. Port 0 takes any free port: once all are bound, one
        /// JSON line on stdout, `{"listening": [addresses bound], "pid"}`,
        /// says which.
        #[arg(long, required = true)]
        listen: Vec<std::net::SocketAddr>,
        /// TARGET=CONTROL destinations; repeatable.
        #[arg(long, required = true)]
        pair: Vec<String>,
        /// Seconds after its send a probe's fate is final.
        #[arg(long, default_value_t = 5.0)]
        settle: f64,
        /// Milliseconds between reads of the logs (tests lengthen it to act
        /// between two reads).
        #[arg(long, default_value_t = 20, hide = true)]
        poll_ms: u64,
    },
    /// Judges a directory written by the observe lab (sent.log, recv.log,
    /// marks.log) offline, by the exporter's rules, and prints it as JSON.
    /// Only marks of the run sent.log holds are judged; a snapshot of logs
    /// still being written is judged as far as it is final.
    ProbeJudge {
        #[arg(long)]
        dir: PathBuf,
        /// Seconds after its send a probe's fate is final: the exporter's
        /// --settle.
        #[arg(long, default_value_t = 5.0)]
        settle: f64,
    },
}

fn pairs(specs: &[String]) -> Result<Vec<(String, String)>, String> {
    specs
        .iter()
        .map(|s| {
            s.split_once('=')
                .map(|(t, c)| (t.to_string(), c.to_string()))
                .ok_or_else(|| format!("--pair {s}: want TARGET=CONTROL"))
        })
        .collect()
}

fn probe_judge(dir: &Path, settle: f64) -> Result<String, String> {
    let read = |f: &str| {
        std::fs::read_to_string(dir.join(f)).map_err(|e| format!("{}: {e}", dir.join(f).display()))
    };
    let sent = read("sent.log")?;
    let first = sent
        .lines()
        .next()
        .ok_or_else(|| format!("{}: empty: no run", dir.join("sent.log").display()))?;
    let run = pathvector_lab::exporter::run_id(first);
    let marks = pathvector_lab::exporter::load_marks(&dir.join("marks.log"), &run)?;
    let report = pathvector_lab::live::offline(&sent, &read("recv.log")?, &marks, settle);
    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
}

#[derive(Clone, Copy, ValueEnum)]
enum RouterKind {
    /// FRR, `lab/frr-block`.
    Frr,
    /// Arista cEOS, `lab/ceos-block` (bring your own image).
    Ceos,
}

impl RouterKind {
    fn name(self) -> &'static str {
        match self {
            RouterKind::Frr => "frr",
            RouterKind::Ceos => "ceos",
        }
    }

    /// Controls this router cannot express, declared so that any other
    /// missing control configuration is a failure.
    fn not_applicable(self, control: Control) -> bool {
        matches!((self, control), (RouterKind::Ceos, Control::NoFibInstall))
    }

    fn default_lab_dir(self) -> &'static str {
        match self {
            RouterKind::Frr => "lab/frr-block",
            RouterKind::Ceos => "lab/ceos-block",
        }
    }
}

#[derive(Args, Clone)]
struct Common {
    /// The pathvectord image to test, uniquely tagged (see the Justfile).
    #[arg(long, env = "PV_LAB_SPEAKER_IMAGE")]
    speaker_image: String,
    /// The receiving router.
    #[arg(long, value_enum, default_value = "frr")]
    router: RouterKind,
    /// Directory holding topology.clab.yml; defaults to the router's.
    #[arg(long)]
    lab_dir: Option<PathBuf>,
    /// The router image, when the topology's default is not wanted (cEOS:
    /// the tag of your imported image).
    #[arg(long, env = "PV_LAB_ROUTER_IMAGE")]
    router_image: Option<String>,
    /// Seconds to wait for the router to report the session Established.
    #[arg(long)]
    session_timeout: Option<f64>,
    /// Where run directories are created; must be outside the repository.
    #[arg(long, env = "PV_LAB_OUT")]
    out: Option<PathBuf>,
    /// Block-and-unblock cycles per family.
    #[arg(long, default_value_t = 1)]
    cycles: u32,
    /// Seconds from the RPC to the block taking effect (profile `block_latency`).
    #[arg(long, default_value_t = 5.0)]
    block_latency: f64,
    /// Seconds from the RPC to traffic flowing again (profile `unblock_latency`).
    #[arg(long, default_value_t = 5.0)]
    unblock_latency: f64,
    /// Probes per second per destination (profile `probe_rate`).
    #[arg(long, default_value_t = 50.0)]
    probe_rate: f64,
    /// Seconds each block and each unblock is held.
    #[arg(long, default_value_t = 2.0)]
    hold: f64,
}

fn repo_root() -> Result<PathBuf, String> {
    let o = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !o.status.success() {
        return Err("not inside a git checkout".into());
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let dest = to.join(entry.file_name());
        if p.is_dir() {
            copy_dir(&p, &dest)?;
        } else {
            std::fs::copy(&p, &dest).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    Ok(())
}

/// Images that must already exist locally, checked before anything is
/// deployed so that a missing one fails with a message saying how to
/// provide it, not as a pull error halfway through a deploy. The pinned
/// FRR and host images are not checked: containerlab pulls them.
async fn preflight(common: &Common) -> Result<(), String> {
    let mut local = vec![(
        common.speaker_image.clone(),
        "the pathvectord image (--speaker-image): `just lab` builds and tags one",
    )];
    match (common.router, &common.router_image) {
        (RouterKind::Ceos, None) => {
            return Err("cEOS is not redistributable: import your own image \
                 (docker import cEOS-lab-<version>.tar.xz ceos:<version>) and pass \
                 its tag with --router-image"
                .to_owned());
        }
        (RouterKind::Ceos, Some(image)) => local.push((
            image.clone(),
            "the cEOS image (--router-image): import it with \
             docker import cEOS-lab-<version>.tar.xz <tag>",
        )),
        (RouterKind::Frr, _) => {}
    }
    for (image, what) in local {
        let found = pathvector_lab::exec::run(
            "docker",
            &["image", "inspect", "--format", "{{.Id}}", &image],
            std::time::Duration::from_secs(30),
        )
        .await
        .is_ok_and(|o| o.status == Some(0));
        if !found {
            return Err(format!("image {image:?} is not available locally; {what}"));
        }
    }
    Ok(())
}

async fn shutdown_signal() -> String {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => "SIGINT".to_owned(),
        _ = term.recv() => "SIGTERM".to_owned(),
    }
}

/// One run. `Ok(report passed, its failures with their kinds)`, or an error before
/// anything was deployed.
#[allow(clippy::too_many_lines)]
async fn one_run(
    common: &Common,
    control: Control,
    fault: Option<Fault>,
    tag: &str,
) -> Result<(bool, Vec<Failure>, PathBuf), String> {
    let repo = repo_root()?;
    preflight(common).await?;
    // The default is found from the repository root, so the runner works
    // from any directory inside the checkout.
    let lab_dir = common
        .lab_dir
        .clone()
        .unwrap_or_else(|| repo.join(common.router.default_lab_dir()));
    let lab_dir =
        std::path::absolute(&lab_dir).map_err(|e| format!("{}: {e}", lab_dir.display()))?;
    let topology = lab_dir.join("topology.clab.yml");
    if !topology.is_file() {
        return Err(format!("no topology at {}", topology.display()));
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock before the epoch: {e}"))?
        .as_secs();
    let name = format!("pvl-{stamp}-{}{tag}", std::process::id());
    let out = common
        .out
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("pathvector-lab"));
    let mut dir = RunDir::create(&out.join(&name), &repo)?;
    // The topology and the shared files its binds name (`../common`).
    let lab_name = lab_dir
        .file_name()
        .map_or_else(|| "lab".to_owned(), |n| n.to_string_lossy().into_owned());
    let mut copies = vec![(lab_dir.clone(), dir.path(&format!("topology/{lab_name}")))];
    if let Some(common) = lab_dir.parent().map(|p| p.join("common"))
        && common.is_dir()
    {
        copies.push((common, dir.path("topology/common")));
    }
    for (from, to) in copies {
        if let Err(e) = copy_dir(&from, &to) {
            dir.write_errors.push(e);
        }
    }

    let mut env = vec![
        ("PV_LAB_NAME".to_owned(), name.clone()),
        (
            "PV_LAB_SPEAKER_IMAGE".to_owned(),
            common.speaker_image.clone(),
        ),
        (
            "CLAB_LABDIR_BASE".to_owned(),
            dir.path("clab").display().to_string(),
        ),
    ];
    if let Some(conf) = control.router_conf() {
        if !lab_dir.join(conf).is_file() {
            return Err(format!(
                "control {control:?} needs {conf} in {}",
                lab_dir.display()
            ));
        }
        env.push(("PV_LAB_ROUTER_CONF".to_owned(), conf.to_owned()));
    }
    if let Some(image) = &common.router_image {
        env.push(("PV_LAB_ROUTER_IMAGE".to_owned(), image.clone()));
    }
    let mut params = Params {
        cycles: common.cycles,
        block_latency: common.block_latency,
        unblock_latency: common.unblock_latency,
        probe_rate: common.probe_rate,
        hold: common.hold,
        ..Params::default()
    };
    if let Some(t) = common.session_timeout {
        params.session_timeout = t;
    } else if matches!(common.router, RouterKind::Ceos) {
        // cEOS takes one to two minutes to boot.
        params.session_timeout = 300.0;
    }
    let settings = Settings {
        repo,
        lab_dir,
        router_kind: common.router.name().to_owned(),
        speaker_image: common.speaker_image.clone(),
        run_dir: dir.root.clone(),
        lab_name: name.clone(),
        control,
        fault,
        params,
    };
    let lab = Lab::new(name.clone(), topology, env);
    let facts = scenario::environment(&settings, &lab).await;
    dir.write_json("run.json", &facts);
    println!(
        "run {name}: control {control:?}, fault {fault:?}, evidence in {}",
        dir.root.display()
    );

    let mut run = Run::new(settings, dir, lab);
    let report = match common.router {
        RouterKind::Frr => {
            let router = Frr {
                container: run.lab.container("router"),
            };
            drive(&mut run, &router).await
        }
        RouterKind::Ceos => {
            let router = Ceos {
                container: run.lab.container("router"),
            };
            drive(&mut run, &router).await
        }
    };
    print_measurements(&run.dir.path("results.json"));
    println!(
        "run {name}: {}",
        if report.passed { "PASS" } else { "FAIL" }
    );
    for f in &report.failures {
        println!("  {}", serde_json::to_string(f).map_err(|e| e.to_string())?);
    }
    Ok((report.passed, report.failures.clone(), run.dir.root.clone()))
}

async fn drive<R: Receiver + Sync>(run: &mut Run, router: &R) -> pathvector_lab::verdict::Report {
    let interrupted = tokio::select! {
        () = run.execute(router) => None,
        s = shutdown_signal() => Some(s),
    };
    run.interrupted = interrupted;
    run.finish(router).await
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run {
            common,
            control,
            fault,
        } => match one_run(&common, control, fault, "").await {
            Ok((passed, _, _)) => {
                if passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("pathvector-lab: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Controls { common } => controls(&common).await,
        Command::ProbeExporter {
            dir,
            listen,
            pair,
            settle,
            poll_ms,
        } => {
            let r = pairs(&pair).and_then(|pairs| {
                pathvector_lab::exporter::run(&pathvector_lab::exporter::Options {
                    dir,
                    listen,
                    pairs,
                    settle,
                    poll: std::time::Duration::from_millis(poll_ms),
                })
            });
            if let Err(e) = r {
                eprintln!("pathvector-lab: {e}");
            }
            ExitCode::FAILURE
        }
        Command::ProbeJudge { dir, settle } => match probe_judge(&dir, settle) {
            Ok(s) => {
                println!("{s}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("pathvector-lab: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

/// Runs the baseline and every control and fault. Each control must fail,
/// and on the assertion named for it: failing for some other reason would
/// not show that the oracle for that defect works.
async fn controls(common: &Common) -> ExitCode {
    let mut cases: Vec<(String, Control, Option<Fault>)> =
        vec![("baseline".into(), Control::None, None)];
    for c in [
        Control::DenyImport,
        Control::NoFibInstall,
        Control::NoDiscard,
        Control::NoSession,
        Control::NoCommunity,
        Control::DropSession,
    ] {
        let name = c
            .to_possible_value()
            .map(|v| v.get_name().to_owned())
            .unwrap_or_default();
        cases.push((name, c, None));
    }
    for f in [
        Fault::KillSender,
        Fault::KillSink,
        Fault::KillCapture,
        Fault::KillFibmon,
        Fault::SkipAssertion,
    ] {
        let name = f
            .to_possible_value()
            .map(|v| v.get_name().to_owned())
            .unwrap_or_default();
        cases.push((name, Control::None, Some(f)));
    }
    let mut table = Vec::new();
    let mut ok = true;
    for (name, control, fault) in cases {
        let expect = Expect::of(control, fault);
        let tag = format!("-{}", &name[..name.len().min(12)]);
        // Resolved as one_run resolves it, from the repository root, so the
        // answer does not depend on the working directory.
        let lab_dir = match &common.lab_dir {
            Some(d) => d.clone(),
            None => match repo_root() {
                Ok(r) => r.join(common.router.default_lab_dir()),
                Err(e) => {
                    ok = false;
                    table.push(format!("{name}: ERROR {e}"));
                    continue;
                }
            },
        };
        if let Some(conf) = control.router_conf()
            && !lab_dir.join(conf).is_file()
        {
            // Not every router can express every defect (cEOS has no
            // equivalent of FRR's table-map filter). Only a control declared
            // not applicable to this router may be skipped; any other
            // missing configuration fails the sweep.
            let line = if common.router.not_applicable(control) {
                format!("{name}: NOT APPLICABLE (no {conf} for this router)")
            } else {
                ok = false;
                format!(
                    "{name}: MISSING ({conf} not found in {})",
                    lab_dir.display()
                )
            };
            println!("{line}");
            table.push(line);
            continue;
        }
        let line = match one_run(common, control, fault, &tag).await {
            Err(e) => {
                ok = false;
                format!("{name}: ERROR {e}")
            }
            Ok((passed, failures, dir)) => {
                let judged = judge_case(expect, passed, &failures);
                ok &= judged.is_ok();
                let expected = match expect {
                    Expect::Pass => "pass".to_owned(),
                    Expect::Fail(id) => format!("{id} to run and fail"),
                    Expect::Missing(id) => format!("only {id} missing"),
                };
                format!(
                    "{name}: {} (run {}, expected {expected}, got: {}); {}",
                    match &judged {
                        Ok(()) => "as expected".to_owned(),
                        Err(why) => format!("UNEXPECTED: {why}"),
                    },
                    if passed { "passed" } else { "failed" },
                    describe_failures(&failures),
                    dir.display()
                )
            }
        };
        println!("{line}");
        table.push(line);
    }
    println!("\nControls:");
    for l in &table {
        println!("  {l}");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Prints the per-cycle latencies, in milliseconds, from `results.json`.
fn print_measurements(results: &Path) {
    let Ok(text) = std::fs::read_to_string(results) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let Some(ms) = v.get("measurements").and_then(|m| m.as_array()) else {
        return;
    };
    if ms.is_empty() {
        return;
    }
    println!("  latency from the RPC being sent, ms: fib = kernel route event, traffic = probes");
    let f = |m: &serde_json::Value, k: &str| {
        m.get(k)
            .and_then(serde_json::Value::as_f64)
            .map_or_else(|| "-".to_owned(), |s| format!("{:.1}", s * 1000.0))
    };
    for m in ms {
        println!(
            "  {:<14} block: fib {:>7} traffic<= {:>7} | unblock: fib {:>7} traffic {:>7}",
            m.get("context")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(""),
            f(m, "fib_block"),
            f(m, "traffic_blocked_within"),
            f(m, "fib_unblock"),
            f(m, "traffic_restored_within"),
        );
    }
}
