//! The block-and-unblock scenario (#277) on the harness of #276.
//!
//! Every verdict is read from outside `pathvectord`: the receiving router's
//! BGP table, its kernel FIB, the timestamped kernel route log, and whether
//! probes arrive at the sink. `pathvectord`'s API is only the driver; its
//! own RIB and logs never count towards a pass.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use pathvector_client::PathvectorClient;
use pathvector_client::types::{NextHopRequirement, Origin, OriginateRouteParams};
use serde::Serialize;

use crate::evidence::{RunDir, first_line, output};
use crate::exec::{docker_exec, now, run};
use crate::kernel::{RouteEvent, parse_monitor_log};
use crate::lab::{Helper, Lab};
use crate::probe::{self, Streams};
use crate::router::{BgpRoute, Family, KernelRoute, Observed, Prefix, Receiver, check_continuity};
use crate::verdict::{AssertionResult, Failure, Outcome, Report, Verdict};

/// Schema of `results.json`; provisional until #291 settles the record.
pub const RECORD_SCHEMA: &str = "pathvector-lab.run/0";
pub const SCENARIO: &str = "block-unblock";
pub const SCENARIO_VERSION: u32 = 1;

/// Lab values (`ROUTE_ORIGINATION_PROFILE.md`, lab addressing).
pub const SPEAKER_AS: u32 = 64496;
pub const BLOCK_COMMUNITY: &str = "64496:666";
const BLOCK_COMMUNITY_RAW: u32 = (64496 << 16) | 0x029a; // 64496:666
/// The speaker's address on its link, as the router sees the neighbour.
pub const SPEAKER_ADDR: &str = "198.51.100.2";
const PROBE_PORT: &str = "9000";
const TCP_PORT: &str = "9001";

/// Lab nodes whose containers must run for the whole scenario.
pub const NODES: &[&str] = &["speaker", "router", "fibmon", "capture", "source", "sink"];

/// A target and a control host route of one family on the sink.
#[derive(Debug, Clone, Copy)]
pub struct Pair {
    pub family: Family,
    pub target: IpAddr,
    pub control: IpAddr,
}

/// # Panics
///
/// Never: the addresses are literals.
#[must_use]
pub fn pairs() -> [Pair; 2] {
    [
        Pair {
            family: Family::Ipv4,
            target: "203.0.113.10".parse().expect("literal"),
            control: "203.0.113.11".parse().expect("literal"),
        },
        Pair {
            family: Family::Ipv6,
            target: "2001:db8:200::10".parse().expect("literal"),
            control: "2001:db8:200::11".parse().expect("literal"),
        },
    ]
}

/// A deliberate defect that the run must catch (a negative control).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Control {
    /// No defect: the run must pass.
    None,
    /// The router's import policy denies every route from the speaker.
    DenyImport,
    /// The router accepts the route but a table-map keeps it out of the FIB.
    NoFibInstall,
    /// The route is installed toward the sink instead of a discard next hop.
    NoDiscard,
    /// The router expects another AS, so the session never establishes.
    NoSession,
    /// The block is originated without the block community.
    NoCommunity,
    /// At each unblock the speaker's BGP connection is killed before the
    /// withdrawal: the route disappears with the session, not by a
    /// withdrawal on it.
    DropSession,
}

impl Control {
    /// The router configuration this control deploys, relative to the
    /// topology directory; `None` is the baseline file.
    #[must_use]
    pub fn router_conf(self) -> Option<&'static str> {
        match self {
            Control::DenyImport => Some("router/controls/deny-import.conf"),
            Control::NoFibInstall => Some("router/controls/no-fib-install.conf"),
            Control::NoDiscard => Some("router/controls/no-discard.conf"),
            Control::NoSession => Some("router/controls/no-session.conf"),
            Control::None | Control::NoCommunity | Control::DropSession => None,
        }
    }

    /// The assertion that must fail for the control to have been caught.
    #[must_use]
    pub fn must_fail(self) -> Option<&'static str> {
        match self {
            Control::None => None,
            Control::DenyImport | Control::NoCommunity => Some(id::BGP_PRESENT),
            Control::NoFibInstall | Control::NoDiscard => Some(id::TARGET_BLOCKED),
            Control::NoSession => Some(id::SESSION),
            Control::DropSession => Some(id::SESSION_CONTINUOUS),
        }
    }
}

/// A fault injected into the harness itself, which must fail the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    /// SIGKILL the probe sender after the first block.
    KillSender,
    /// SIGKILL the probe sink after the first block.
    KillSink,
    /// Kill the packet capture after the first block.
    KillCapture,
    /// Kill the kernel route monitor after the first block.
    KillFibmon,
    /// Do not record one declared assertion.
    SkipAssertion,
}

impl Fault {
    /// The assertion that must fail (or be missing) for the fault to have
    /// been caught.
    #[must_use]
    pub fn must_fail(self) -> &'static str {
        match self {
            Fault::KillSender | Fault::KillSink => id::HELPERS,
            Fault::KillCapture | Fault::KillFibmon => id::NODES_RUNNING,
            Fault::SkipAssertion => id::CONTROL_UNAFFECTED,
        }
    }
}

/// What one case of the controls sweep must produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// The run passes (the baseline).
    Pass,
    /// The named assertion ran and failed. Missing does not count: a run
    /// that broke before reaching the assertion shows nothing about it.
    Fail(&'static str),
    /// The named assertion produced no result, and nothing else went wrong
    /// (the `skip-assertion` fault, which proves Missing fails a run).
    Missing(&'static str),
}

impl Expect {
    /// The expectation for a case of the sweep.
    #[must_use]
    pub fn of(control: Control, fault: Option<Fault>) -> Self {
        match (fault, control.must_fail()) {
            (Some(Fault::SkipAssertion), _) => Expect::Missing(Fault::SkipAssertion.must_fail()),
            (Some(f), _) => Expect::Fail(f.must_fail()),
            (None, Some(id)) => Expect::Fail(id),
            (None, None) => Expect::Pass,
        }
    }
}

/// Whether a sweep case showed what it was meant to.
///
/// # Errors
///
/// Why not: the baseline failed, the named assertion did not run and fail
/// (it was missing, or passed), or the deliberate skip was not exactly a
/// missing result for its target.
pub fn judge_case(expect: Expect, passed: bool, failures: &[Failure]) -> Result<(), String> {
    let failed_on = |id: &str| {
        failures
            .iter()
            .any(|f| matches!(f, Failure::Failed { id: i, .. } if i == id))
    };
    let missing = |id: &str| {
        failures
            .iter()
            .any(|f| matches!(f, Failure::Missing { id: i } if i == id))
    };
    match expect {
        Expect::Pass if passed => Ok(()),
        Expect::Pass => Err("the baseline failed".to_owned()),
        Expect::Fail(_) if passed => Err("the run passed".to_owned()),
        Expect::Fail(id) if failed_on(id) => Ok(()),
        Expect::Fail(id) if missing(id) => Err(format!(
            "{id} never ran (missing), so the run shows nothing about it"
        )),
        Expect::Fail(id) => Err(format!("{id} did not fail")),
        Expect::Missing(id) if passed => Err(format!("the run passed; {id} was not missing")),
        Expect::Missing(id) => {
            let only_target = failures
                .iter()
                .all(|f| matches!(f, Failure::Missing { id: i } if i == id));
            if missing(id) && only_target {
                Ok(())
            } else {
                Err(format!(
                    "expected only {id} missing, got: {}",
                    describe_failures(failures)
                ))
            }
        }
    }
}

/// `failed id`, `missing id`, ... for a sweep line.
#[must_use]
pub fn describe_failures(failures: &[Failure]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for f in failures {
        let s = match f {
            Failure::Failed { id, .. } => format!("failed {id}"),
            Failure::Missing { id } => format!("missing {id}"),
            Failure::Undeclared { id } => format!("undeclared {id}"),
            Failure::NothingDeclared => "nothing declared".to_owned(),
        };
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    if seen.is_empty() {
        "-".to_owned()
    } else {
        seen.join(", ")
    }
}

/// Assertion identifiers. Stable: results are compared across runs by them.
pub mod id {
    pub const DEPLOY: &str = "harness.deploy";
    pub const SESSION: &str = "session.established";
    pub const API: &str = "api.reachable";
    pub const PROBES_STARTED: &str = "harness.probes_started";
    pub const BASELINE_ROUTER: &str = "baseline.router_clean";
    pub const BASELINE_TRAFFIC: &str = "baseline.traffic";
    pub const BASELINE_TCP: &str = "baseline.tcp";
    pub const ORIGINATE: &str = "api.originate";
    pub const BGP_PRESENT: &str = "router.bgp.block_present";
    pub const FIB_PRESENT: &str = "router.fib.discard_present";
    pub const CONTROL_ROUTES: &str = "router.control_untouched";
    pub const FIB_BLOCK_DEADLINE: &str = "deadline.fib_block";
    pub const TARGET_BLOCKED: &str = "traffic.target_blocked";
    pub const WITHDRAW: &str = "api.withdraw";
    pub const BGP_ABSENT: &str = "router.bgp.block_absent";
    pub const FIB_ABSENT: &str = "router.fib.discard_absent";
    pub const SESSION_CONTINUOUS: &str = "router.session_continuous";
    pub const FIB_UNBLOCK_DEADLINE: &str = "deadline.fib_unblock";
    pub const TARGET_RESTORED: &str = "traffic.target_restored";
    pub const CONTROL_UNAFFECTED: &str = "traffic.control_unaffected";
    pub const FINAL_TCP: &str = "final.tcp";
    pub const PROBE_STREAM: &str = "harness.probe_stream";
    pub const HELPERS: &str = "harness.helpers";
    pub const NODES_RUNNING: &str = "harness.nodes_running";
    pub const CAPTURES: &str = "harness.captures";
    pub const FIB_MONITOR: &str = "harness.fib_monitor";
    pub const COLLECTION: &str = "harness.collection";
    pub const TEARDOWN: &str = "harness.teardown";

    /// Every assertion the scenario declares, in the order it makes them.
    pub const ALL: &[&str] = &[
        DEPLOY,
        SESSION,
        API,
        PROBES_STARTED,
        BASELINE_ROUTER,
        BASELINE_TRAFFIC,
        BASELINE_TCP,
        ORIGINATE,
        BGP_PRESENT,
        FIB_PRESENT,
        CONTROL_ROUTES,
        FIB_BLOCK_DEADLINE,
        TARGET_BLOCKED,
        WITHDRAW,
        BGP_ABSENT,
        FIB_ABSENT,
        SESSION_CONTINUOUS,
        FIB_UNBLOCK_DEADLINE,
        TARGET_RESTORED,
        CONTROL_UNAFFECTED,
        FINAL_TCP,
        PROBE_STREAM,
        HELPERS,
        NODES_RUNNING,
        CAPTURES,
        FIB_MONITOR,
        COLLECTION,
        TEARDOWN,
    ];
}

/// Timing and pass criteria. Deadlines are the profile's provisional lab
/// defaults (`block_latency`, `unblock_latency`, `probe_rate`).
#[derive(Debug, Clone, Serialize)]
pub struct Params {
    pub cycles: u32,
    pub block_latency: f64,
    pub unblock_latency: f64,
    pub probe_rate: f64,
    /// How long each block and each unblock is held.
    pub hold: f64,
    pub session_timeout: f64,
    /// How long to wait for the router to show a change before failing.
    pub observe_timeout: f64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            cycles: 1,
            block_latency: 5.0,
            unblock_latency: 5.0,
            probe_rate: 50.0,
            hold: 2.0,
            session_timeout: 60.0,
            observe_timeout: 10.0,
        }
    }
}

/// What one run is.
#[derive(Debug, Clone)]
pub struct Settings {
    pub repo: PathBuf,
    /// Directory holding `topology.clab.yml`.
    pub lab_dir: PathBuf,
    pub router_kind: String,
    pub speaker_image: String,
    pub run_dir: PathBuf,
    pub lab_name: String,
    pub control: Control,
    pub fault: Option<Fault>,
    pub params: Params,
}

/// One block-and-unblock of one family.
#[derive(Debug, Clone, Serialize)]
struct Cycle {
    context: String,
    family: Family,
    target: IpAddr,
    t_block: f64,
    t_block_returned: Option<f64>,
    t_unblock: Option<f64>,
    t_unblock_returned: Option<f64>,
}

/// Latencies of one cycle, in seconds from the RPC being sent.
#[derive(Debug, Clone, Serialize)]
pub struct Measurement {
    pub context: String,
    pub family: Family,
    pub originate_rpc: Option<f64>,
    pub fib_block: Option<f64>,
    pub traffic_blocked_within: Option<f64>,
    pub withdraw_rpc: Option<f64>,
    pub fib_unblock: Option<f64>,
    pub traffic_restored_within: Option<f64>,
}

/// A run in progress.
pub struct Run {
    pub settings: Settings,
    pub dir: RunDir,
    pub lab: Lab,
    verdict: Verdict,
    helpers: Vec<Helper>,
    cycles: Vec<Cycle>,
    baseline: Option<(f64, f64)>,
    traffic_end: Option<f64>,
    measurements: Vec<Measurement>,
    pub interrupted: Option<String>,
}

impl Run {
    #[must_use]
    pub fn new(settings: Settings, dir: RunDir, lab: Lab) -> Self {
        let mut verdict = Verdict::new();
        for a in id::ALL {
            verdict.declare(a);
        }
        Self {
            settings,
            dir,
            lab,
            verdict,
            helpers: Vec::new(),
            cycles: Vec::new(),
            baseline: None,
            traffic_end: None,
            measurements: Vec::new(),
            interrupted: None,
        }
    }

    fn record(&mut self, id: &str, context: &str, outcome: Outcome, evidence: Vec<String>) {
        if self.settings.fault == Some(Fault::SkipAssertion) && id == id::CONTROL_UNAFFECTED {
            return;
        }
        let mark = if outcome == Outcome::Pass {
            "pass"
        } else {
            "FAIL"
        };
        match &outcome {
            Outcome::Pass => println!("  {mark} {id} {context}"),
            Outcome::Fail(r) => println!("  {mark} {id} {context}: {r}"),
        }
        self.verdict.record(AssertionResult {
            id: id.to_owned(),
            context: context.to_owned(),
            outcome,
            decided_at: now(),
            evidence,
        });
    }

    fn pass(&mut self, id: &str, context: &str, evidence: Vec<String>) {
        self.record(id, context, Outcome::Pass, evidence);
    }

    fn fail(&mut self, id: &str, context: &str, reason: impl Into<String>, evidence: Vec<String>) {
        self.record(id, context, Outcome::Fail(reason.into()), evidence);
    }

    fn check(&mut self, id: &str, context: &str, result: Result<(), String>, ev: Vec<String>) {
        match result {
            Ok(()) => self.pass(id, context, ev),
            Err(r) => self.fail(id, context, r, ev),
        }
    }

    fn keep<T>(
        &mut self,
        id: &str,
        context: &str,
        obs: &Result<Observed<T>, String>,
    ) -> Vec<String> {
        match obs {
            Ok(o) => vec![self.dir.observation(id, context, "txt", &o.raw)],
            Err(e) => vec![self.dir.observation(id, context, "err", e)],
        }
    }

    /// Deploys and drives the scenario. Returns early, with the reason
    /// recorded, when a later step cannot mean anything; the assertions it
    /// did not reach are then missing, which fails the run.
    pub async fn execute<R: Receiver + Sync>(&mut self, router: &R) {
        if let Err(e) = self.execute_inner(router).await {
            println!("  scenario stopped: {e}");
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_inner<R: Receiver + Sync>(&mut self, router: &R) -> Result<(), String> {
        let p = self.settings.params.clone();
        println!("deploying lab {}", self.lab.name);
        let deployed = self.lab.deploy().await;
        let log = self.dir.write(
            "containerlab-deploy.log",
            deployed.as_ref().unwrap_or_else(|e| e).as_bytes(),
        );
        match deployed {
            Ok(_) => self.pass(id::DEPLOY, "", vec![log]),
            Err(e) => {
                self.fail(id::DEPLOY, "", first_line_of(&e), vec![log]);
                return Err("deploy failed".into());
            }
        }

        // Readiness is the router reporting the session Established in both
        // families, never a sleep and never the speaker's own view.
        let peer: IpAddr = SPEAKER_ADDR.parse().expect("literal");
        let deadline = now() + p.session_timeout;
        let mut last;
        loop {
            last = router.session(peer).await;
            if let Ok(o) = &last {
                let up = [Family::Ipv4, Family::Ipv6]
                    .iter()
                    .all(|f| o.value.get(f).is_some_and(|s| R::is_established(s)));
                if up {
                    break;
                }
            }
            if now() > deadline {
                let ev = self.keep(id::SESSION, "", &last);
                let why = match &last {
                    Ok(o) => format!(
                        "not Established in both families after {}s: {:?}",
                        p.session_timeout, o.value
                    ),
                    Err(e) => format!(
                        "no readable session state after {}s: {e}",
                        p.session_timeout
                    ),
                };
                self.fail(id::SESSION, "", why, ev);
                return Err("session never established".into());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let ev = self.keep(id::SESSION, "", &last);
        self.pass(id::SESSION, "ipv4+ipv6", ev);

        // The driver: the gRPC API, over the management network.
        let ip = self.lab.mgmt_ipv4("speaker").await?;
        let url = format!("http://{ip}:51200");
        let mut client = match grpc(async { PathvectorClient::connect(&url) }).await {
            Ok(c) => c,
            Err(e) => {
                self.fail(id::API, &url, e, vec![]);
                return Err("API unreachable".into());
            }
        };
        let deadline = now() + 30.0;
        loop {
            match grpc(client.list_originated_routes()).await {
                Ok(routes) if routes.is_empty() => {
                    self.pass(id::API, &url, vec![]);
                    break;
                }
                Ok(routes) => {
                    self.fail(
                        id::API,
                        &url,
                        format!("{} routes already originated", routes.len()),
                        vec![],
                    );
                    return Err("speaker not clean".into());
                }
                Err(e) if now() > deadline => {
                    self.fail(id::API, &url, e, vec![]);
                    return Err("API unreachable".into());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }

        self.start_probes().await?;

        // Baseline: nothing blocked, everything reachable.
        let mut problems = Vec::new();
        let mut ev = Vec::new();
        for pair in pairs() {
            for addr in [pair.target, pair.control] {
                let prefix = Prefix::host(addr);
                let ctx = format!("{prefix}");
                let b = router.bgp_route(prefix).await;
                ev.extend(self.keep(id::BASELINE_ROUTER, &ctx, &b));
                match b {
                    Ok(o) if o.value.is_none() => {}
                    Ok(o) => problems.push(format!("BGP route for {prefix}: {:?}", o.value)),
                    Err(e) => problems.push(e),
                }
                let k = router.kernel_routes(prefix).await;
                ev.extend(self.keep(id::BASELINE_ROUTER, &ctx, &k));
                match k {
                    Ok(o) if o.value.is_empty() => {}
                    Ok(o) => problems.push(format!("kernel route for {prefix}: {:?}", o.value)),
                    Err(e) => problems.push(e),
                }
            }
        }
        let r = if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        };
        self.check(id::BASELINE_ROUTER, "", r, ev);
        let t0 = now();
        tokio::time::sleep(Duration::from_secs(2)).await;
        self.baseline = Some((t0, now()));
        let r = self.tcp_all(&[]).await;
        self.check(id::BASELINE_TCP, "", r, vec![]);

        let community = if self.settings.control == Control::NoCommunity {
            vec![]
        } else {
            vec![BLOCK_COMMUNITY_RAW]
        };
        for c in 1..=p.cycles {
            for pair in pairs() {
                let ctx = format!("cycle {c} {}", pair.family.as_str());
                println!("{ctx}: block {}", pair.target);
                let prefix = Prefix::host(pair.target);
                let params = OriginateRouteParams {
                    prefix: prefix.to_string(),
                    next_hop: match pair.family {
                        Family::Ipv4 => SPEAKER_ADDR.to_owned(),
                        Family::Ipv6 => "::".to_owned(),
                    },
                    origin: Origin::Igp,
                    communities: community.clone(),
                    large_communities: vec![],
                    extended_communities: vec![],
                    local_pref: None,
                    med: None,
                    next_hop_requirement: NextHopRequirement::ExportPolicy,
                };
                let before = router.session_identity(peer).await;
                let t_block = now();
                let res = grpc(client.originate_route(params)).await;
                let t_ret = now();
                self.cycles.push(Cycle {
                    context: ctx.clone(),
                    family: pair.family,
                    target: pair.target,
                    t_block,
                    t_block_returned: Some(t_ret),
                    t_unblock: None,
                    t_unblock_returned: None,
                });
                match res {
                    Ok(_) => self.pass(id::ORIGINATE, &ctx, vec![]),
                    Err(e) => self.fail(id::ORIGINATE, &ctx, e, vec![]),
                }
                if c == 1 && pair.family == Family::Ipv4 {
                    self.inject_fault().await;
                }

                let ev_route = self
                    .wait_bgp(router, prefix, &ctx, true, p.observe_timeout)
                    .await;
                let ev_fib = self
                    .wait_fib(router, prefix, &ctx, true, p.observe_timeout)
                    .await;
                let _ = (ev_route, ev_fib);
                self.control_untouched(router, pair, &ctx).await;
                tokio::time::sleep(Duration::from_secs_f64(p.hold)).await;

                println!("{ctx}: unblock {}", pair.target);
                let t_unblock = now();
                if self.settings.control == Control::DropSession {
                    self.drop_session().await;
                }
                let res = grpc(client.withdraw_originated_route(&prefix.to_string())).await;
                let t_ret = now();
                if let Some(cy) = self.cycles.last_mut() {
                    cy.t_unblock = Some(t_unblock);
                    cy.t_unblock_returned = Some(t_ret);
                }
                match res {
                    Ok(()) => self.pass(id::WITHDRAW, &ctx, vec![]),
                    Err(e) => self.fail(id::WITHDRAW, &ctx, e, vec![]),
                }
                self.wait_bgp(router, prefix, &ctx, false, p.observe_timeout)
                    .await;
                self.wait_fib(router, prefix, &ctx, false, p.observe_timeout)
                    .await;
                // The route must have gone by a withdrawal on the session it
                // was announced on, not with the session.
                let after = router.session_identity(peer).await;
                let mut ev = self.keep(id::SESSION_CONTINUOUS, &format!("{ctx} before"), &before);
                ev.extend(self.keep(id::SESSION_CONTINUOUS, &format!("{ctx} after"), &after));
                let r = match (&before, &after) {
                    (Ok(b), Ok(a)) => check_continuity(&b.value, &a.value, R::is_established),
                    (Err(e), _) | (_, Err(e)) => Err(format!("no session identity: {e}")),
                };
                self.check(id::SESSION_CONTINUOUS, &ctx, r, ev);
                tokio::time::sleep(Duration::from_secs_f64(p.hold)).await;
            }
        }

        let r = self.tcp_all(&[]).await;
        self.check(id::FINAL_TCP, "", r, vec![]);
        self.traffic_end = Some(now());
        self.stop_probes().await;
        Ok(())
    }

    async fn start_probes(&mut self) -> Result<(), String> {
        let sink_log = self.dir.path("probes/sink.jsonl");
        let sent_log = self.dir.path("probes/sender.jsonl");
        std::fs::create_dir_all(self.dir.path("probes")).map_err(|e| e.to_string())?;
        let sink = Helper::start(
            "sink",
            &self.lab.container("sink"),
            "probe.py sink",
            &[
                "python3",
                "-u",
                "/lab/probe.py",
                "sink",
                "--port",
                PROBE_PORT,
                "--tcp-port",
                TCP_PORT,
            ],
            &sink_log,
        )?;
        self.helpers.push(sink);
        if let Err(e) = wait_for_line(&sink_log, "\"start\"", 10.0).await {
            self.fail(
                id::PROBES_STARTED,
                "sink",
                e,
                vec!["probes/sink.jsonl".into()],
            );
            return Err("probe sink did not start".into());
        }
        let rate = format!("{}", self.settings.params.probe_rate);
        let mut args = vec![
            "python3",
            "-u",
            "/lab/probe.py",
            "send",
            "--rate",
            &rate,
            "--port",
            PROBE_PORT,
        ];
        let dsts: Vec<String> = pairs()
            .iter()
            .flat_map(|p| [p.target.to_string(), p.control.to_string()])
            .collect();
        args.extend(dsts.iter().map(String::as_str));
        let sender = Helper::start(
            "sender",
            &self.lab.container("source"),
            "probe.py send",
            &args,
            &sent_log,
        )?;
        self.helpers.push(sender);
        if let Err(e) = wait_for_line(&sent_log, "\"sent\"", 10.0).await {
            self.fail(
                id::PROBES_STARTED,
                "sender",
                e,
                vec!["probes/sender.jsonl".into()],
            );
            return Err("probe sender did not start".into());
        }
        self.pass(id::PROBES_STARTED, "", vec![]);
        Ok(())
    }

    async fn stop_probes(&mut self) {
        // The sender first, then a second for the last probes to land.
        let mut helpers = std::mem::take(&mut self.helpers);
        for h in helpers.iter_mut().rev() {
            let r = h.stop().await;
            let name = h.name.clone();
            self.check(id::HELPERS, &name, r, vec![]);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// TCP connects from the source to every target and control address.
    async fn tcp_all(&mut self, _skip: &[IpAddr]) -> Result<(), String> {
        let source = self.lab.container("source");
        let mut bad = Vec::new();
        for pair in pairs() {
            for addr in [pair.target, pair.control] {
                let a = addr.to_string();
                match run(
                    "docker",
                    &["exec", &source, "nc", "-z", "-w", "2", &a, TCP_PORT],
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(o) if o.success() => {}
                    Ok(o) => bad.push(format!("{a}: exit {:?} {}", o.status, o.stderr.trim())),
                    Err(e) => bad.push(format!("{a}: {e}")),
                }
            }
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!("no TCP connection to {}", bad.join(", ")))
        }
    }

    /// The `drop-session` control: kills the speaker's BGP connection, as a
    /// speaker that closes the session instead of withdrawing would.
    async fn drop_session(&mut self) {
        let r = docker_exec(
            &self.lab.container("speaker"),
            &[
                "ss",
                "-K",
                "-tn",
                "state",
                "established",
                "( sport = :179 or dport = :179 )",
            ],
            Duration::from_secs(10),
        )
        .await;
        match r {
            Ok(o) => println!(
                "  control drop-session: killed {}",
                o.stdout.trim().replace('\n', " | ")
            ),
            Err(e) => println!("  control drop-session: ss -K failed: {e}"),
        }
    }

    async fn inject_fault(&mut self) {
        let Some(fault) = self.settings.fault else {
            return;
        };
        println!("  injecting fault {fault:?}");
        let r = match fault {
            Fault::KillSender => {
                docker_exec(
                    &self.lab.container("source"),
                    &["pkill", "-KILL", "-f", "probe.py send"],
                    Duration::from_secs(10),
                )
                .await
            }
            Fault::KillSink => {
                docker_exec(
                    &self.lab.container("sink"),
                    &["pkill", "-KILL", "-f", "probe.py sink"],
                    Duration::from_secs(10),
                )
                .await
            }
            Fault::KillCapture => {
                docker_exec(
                    &self.lab.container("capture"),
                    &["pkill", "-KILL", "tcpdump"],
                    Duration::from_secs(10),
                )
                .await
            }
            Fault::KillFibmon => {
                crate::exec::run_ok(
                    "docker",
                    &["kill", &self.lab.container("fibmon")],
                    Duration::from_secs(30),
                )
                .await
            }
            Fault::SkipAssertion => return,
        };
        if let Err(e) = r {
            println!("  fault injection failed: {e}");
        }
    }

    /// Polls the router's BGP table until the block is present with the
    /// expected attributes (or absent), or the timeout passes.
    async fn wait_bgp<R: Receiver + Sync>(
        &mut self,
        router: &R,
        prefix: Prefix,
        ctx: &str,
        present: bool,
        timeout: f64,
    ) -> Vec<String> {
        let id = if present {
            id::BGP_PRESENT
        } else {
            id::BGP_ABSENT
        };
        let deadline = now() + timeout;
        let peer: IpAddr = SPEAKER_ADDR.parse().expect("literal");
        loop {
            let obs = router.bgp_route(prefix).await;
            let verdict = match &obs {
                Err(e) => Err(e.clone()),
                Ok(o) => {
                    if present {
                        o.value
                            .as_ref()
                            .ok_or_else(|| format!("{prefix} not in the BGP table"))
                            .and_then(|r| check_block_route(r, peer))
                    } else if let Some(r) = &o.value {
                        Err(format!("{prefix} still in the BGP table: {r:?}"))
                    } else {
                        Ok(())
                    }
                }
            };
            if verdict.is_ok() || now() > deadline {
                let ev = self.keep(id, ctx, &obs);
                let verdict = verdict.map_err(|e| format!("{e} (after {timeout}s)"));
                self.check(id, ctx, verdict, ev.clone());
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Polls the router's kernel FIB until the prefix has exactly one route
    /// and it discards (or it has none), or the timeout passes.
    async fn wait_fib<R: Receiver + Sync>(
        &mut self,
        router: &R,
        prefix: Prefix,
        ctx: &str,
        present: bool,
        timeout: f64,
    ) -> Vec<String> {
        let id = if present {
            id::FIB_PRESENT
        } else {
            id::FIB_ABSENT
        };
        let deadline = now() + timeout;
        loop {
            let obs = router.kernel_routes(prefix).await;
            let verdict = match &obs {
                Err(e) => Err(e.clone()),
                Ok(o) => check_fib(&o.value, prefix, present),
            };
            if verdict.is_ok() || now() > deadline {
                let ev = self.keep(id, ctx, &obs);
                let verdict = verdict.map_err(|e| format!("{e} (after {timeout}s)"));
                self.check(id, ctx, verdict, ev.clone());
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn control_untouched<R: Receiver + Sync>(&mut self, router: &R, pair: Pair, ctx: &str) {
        let prefix = Prefix::host(pair.control);
        let b = router.bgp_route(prefix).await;
        let k = router.kernel_routes(prefix).await;
        let mut ev = self.keep(id::CONTROL_ROUTES, ctx, &b);
        ev.extend(self.keep(id::CONTROL_ROUTES, ctx, &k));
        let r = match (b, k) {
            (Ok(b), Ok(k)) if b.value.is_none() && k.value.is_empty() => Ok(()),
            (Ok(b), Ok(k)) => Err(format!(
                "control {prefix}: BGP {:?}, kernel {:?}",
                b.value, k.value
            )),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        self.check(id::CONTROL_ROUTES, ctx, r, ev);
    }

    /// Collects the evidence, judges the recorded streams and logs, and tears
    /// the lab down. Always runs, whatever happened before.
    pub async fn finish<R: Receiver + Sync>(&mut self, router: &R) -> Report {
        if let Some(why) = self.interrupted.clone() {
            println!("interrupted: {why}");
        }
        // A helper still running here means the scenario did not stop it.
        let mut helpers = std::mem::take(&mut self.helpers);
        for h in &mut helpers {
            let r = match h.exited() {
                Some(how) => Err(format!("exited early: {how}")),
                None => Err("still running when the scenario ended".to_owned()),
            };
            let name = h.name.clone();
            self.check(id::HELPERS, &name, r, vec![]);
        }
        drop(helpers);

        let mut collect_errors = Vec::new();
        self.nodes_running().await;
        let images = node_images(&self.lab).await;
        self.dir.write_json("images.json", &images);
        self.collect(router, &mut collect_errors).await;
        self.analyse();

        let teardown = self.lab.destroy().await;
        let log = self.dir.write(
            "containerlab-destroy.log",
            teardown.as_ref().unwrap_or_else(|e| e).as_bytes(),
        );
        match teardown {
            Ok(_) => self.pass(id::TEARDOWN, "", vec![log]),
            Err(e) => self.fail(id::TEARDOWN, "", first_line_of(&e), vec![log]),
        }
        collect_errors.append(&mut self.dir.write_errors);
        if collect_errors.is_empty() {
            self.pass(id::COLLECTION, "", vec![]);
        } else {
            self.fail(id::COLLECTION, "", collect_errors.join("; "), vec![]);
        }
        let report = self.verdict.finish();
        let record = Record {
            schema: RECORD_SCHEMA,
            scenario: SCENARIO,
            scenario_version: SCENARIO_VERSION,
            lab: &self.lab.name,
            router: &self.settings.router_kind,
            control: self.settings.control,
            fault: self.settings.fault,
            params: &self.settings.params,
            interrupted: self.interrupted.as_deref(),
            passed: report.passed,
            failures: &report.failures,
            measurements: &self.measurements,
            cycles: &self.cycles,
            results: &report.results,
        };
        self.dir.write_json("results.json", &record);
        finish_record(report, &std::mem::take(&mut self.dir.write_errors))
    }

    async fn nodes_running(&mut self) {
        let mut bad = Vec::new();
        let mut states = String::new();
        for node in NODES {
            match self.lab.state(node).await {
                Ok(s) => {
                    let _ = writeln!(states, "{node}: {s}");
                    if !s.starts_with("running ") || !s.ends_with(" 0") {
                        bad.push(format!("{node} is {s}"));
                    }
                }
                Err(e) => bad.push(format!("{node}: {e}")),
            }
        }
        let ev = self.dir.write("node-states.txt", &states);
        let r = if bad.is_empty() {
            Ok(())
        } else {
            Err(bad.join("; "))
        };
        self.check(id::NODES_RUNNING, "", r, vec![ev]);
    }

    async fn collect<R: Receiver + Sync>(&mut self, router: &R, errors: &mut Vec<String>) {
        for node in NODES {
            let c = self.lab.container(node);
            // `docker logs` replays the container's stdout and stderr on its own.
            match run("docker", &["logs", "-t", &c], Duration::from_secs(60)).await {
                Ok(o) if o.success() => {
                    self.dir.write(&format!("logs/{node}.log"), o.stdout);
                    self.dir.write(&format!("logs/{node}.stderr.log"), o.stderr);
                }
                Ok(o) => errors.push(format!("logs of {node}: exit {:?}", o.status)),
                Err(e) => errors.push(format!("logs of {node}: {e}")),
            }
            match output("docker", &["inspect", &c]).await {
                Ok(s) => {
                    self.dir.write(&format!("inspect/{node}.json"), s);
                }
                Err(e) => errors.push(format!("inspect {node}: {e}")),
            }
        }
        for (file, r) in router.diagnostics().await {
            match r {
                Ok(s) => {
                    self.dir.write(&format!("router/{file}"), s);
                }
                Err(e) => errors.push(format!("router {file}: {e}")),
            }
        }
        match router.version().await {
            Ok(v) => {
                self.dir.write("router/version-reported.txt", v.value);
            }
            Err(e) => errors.push(format!("router version: {e}")),
        }
        let dest = self.dir.path("captures");
        let src = format!("{}:/captures/.", self.lab.container("capture"));
        let _ = std::fs::create_dir_all(&dest);
        let cp = crate::exec::run_ok(
            "docker",
            &["cp", &src, &dest.display().to_string()],
            Duration::from_secs(60),
        )
        .await;
        let mut bad = Vec::new();
        if let Err(e) = cp {
            bad.push(e);
        }
        for f in ["speaker-link.pcap", "destination-link.pcap"] {
            // A pcap header is 24 bytes; anything more holds packets.
            match std::fs::metadata(dest.join(f)) {
                Ok(m) if m.len() > 24 => {}
                Ok(m) => bad.push(format!("{f} holds no packets ({} bytes)", m.len())),
                Err(e) => bad.push(format!("{f}: {e}")),
            }
        }
        let r = if bad.is_empty() {
            Ok(())
        } else {
            Err(bad.join("; "))
        };
        self.check(id::CAPTURES, "", r, vec!["captures/".into()]);
    }

    /// Judges the probe streams and the kernel route log against the times
    /// the RPCs were sent. Runs after collection, so a missing log is a
    /// failure here and not a silent skip.
    #[allow(clippy::too_many_lines, clippy::many_single_char_names)]
    fn analyse(&mut self) {
        let p = self.settings.params.clone();
        let fib = std::fs::read_to_string(self.dir.path("logs/fibmon.log"))
            .map_err(|e| format!("fibmon log: {e}"))
            .and_then(|s| {
                // `docker logs -t` prefixes its own receive time; strip it.
                let lines: String = s
                    .lines()
                    .map(|l| l.split_once(' ').map_or(l, |(_, rest)| rest))
                    .fold(String::new(), |mut acc, l| {
                        acc.push_str(l);
                        acc.push('\n');
                        acc
                    });
                parse_monitor_log(&lines)
            });
        let events: Option<Vec<RouteEvent>> = match fib {
            Ok(ev) if !ev.is_empty() => {
                self.pass(id::FIB_MONITOR, "", vec!["logs/fibmon.log".into()]);
                Some(ev)
            }
            Ok(_) => {
                self.fail(
                    id::FIB_MONITOR,
                    "",
                    "the route monitor logged nothing",
                    vec!["logs/fibmon.log".into()],
                );
                None
            }
            Err(e) => {
                self.fail(id::FIB_MONITOR, "", e, vec!["logs/fibmon.log".into()]);
                None
            }
        };

        let streams = match (
            std::fs::read_to_string(self.dir.path("probes/sender.jsonl")),
            std::fs::read_to_string(self.dir.path("probes/sink.jsonl")),
        ) {
            (Ok(s), Ok(r)) => probe::parse(&s, &r),
            (Err(e), _) | (_, Err(e)) => Err(format!("probe logs: {e}")),
        };
        let ev = vec!["probes/".to_owned()];
        let streams: Option<Streams> = match streams {
            Ok(s) => {
                let mut bad = Vec::new();
                for pair in pairs() {
                    for a in [pair.target, pair.control] {
                        if s.by_dst.get(&a.to_string()).is_none_or(Vec::is_empty) {
                            bad.push(format!("nothing was sent to {a}"));
                        }
                    }
                }
                if s.send_errors > 0 {
                    bad.push(format!("{} send errors", s.send_errors));
                }
                if s.unexpected > 0 {
                    bad.push(format!("{} unexpected datagrams at the sink", s.unexpected));
                }
                if !(s.sender_stopped && s.sink_stopped) {
                    bad.push("a probe helper did not stop cleanly".into());
                }
                let r = if bad.is_empty() {
                    Ok(())
                } else {
                    Err(bad.join("; "))
                };
                self.check(id::PROBE_STREAM, "", r, ev.clone());
                Some(s)
            }
            Err(e) => {
                self.fail(id::PROBE_STREAM, "", e, ev.clone());
                None
            }
        };

        if let (Some(s), Some((b0, b1))) = (&streams, self.baseline) {
            let mut bad = Vec::new();
            for pair in pairs() {
                for a in [pair.target, pair.control] {
                    let probes = s.by_dst.get(&a.to_string()).map_or(&[][..], Vec::as_slice);
                    let (sent, lost) = probe::losses(probes, b0, b1);
                    if sent == 0 || lost > 0 {
                        bad.push(format!("{a}: {lost} of {sent} lost"));
                    }
                }
            }
            let r = if bad.is_empty() {
                Ok(())
            } else {
                Err(bad.join("; "))
            };
            self.check(id::BASELINE_TRAFFIC, "", r, ev.clone());
        }

        let end = self.traffic_end.unwrap_or(f64::INFINITY);
        let cycles = self.cycles.clone();
        for (i, cy) in cycles.iter().enumerate() {
            let prefix = Prefix::host(cy.target);
            let mut m = Measurement {
                context: cy.context.clone(),
                family: cy.family,
                originate_rpc: cy.t_block_returned.map(|t| t - cy.t_block),
                fib_block: None,
                traffic_blocked_within: None,
                withdraw_rpc: cy.t_unblock.zip(cy.t_unblock_returned).map(|(a, b)| b - a),
                fib_unblock: None,
                traffic_restored_within: None,
            };
            let Some(t_unblock) = cy.t_unblock else {
                self.measurements.push(m);
                continue;
            };
            // The next change to the same target, or the end of traffic.
            let next = cycles[i + 1..]
                .iter()
                .find(|n| n.target == cy.target)
                .map_or(end, |n| n.t_block);

            if let Some(ev) = &events {
                let add = ev.iter().find(|e| {
                    !e.deleted
                        && e.route_type == "blackhole"
                        && e.is_for(prefix)
                        && e.t >= cy.t_block
                        && e.t < t_unblock
                });
                let del = ev
                    .iter()
                    .find(|e| e.deleted && e.is_for(prefix) && e.t >= t_unblock && e.t < next);
                m.fib_block = add.map(|e| e.t - cy.t_block);
                m.fib_unblock = del.map(|e| e.t - t_unblock);
                let r = match m.fib_block {
                    None => Err(format!(
                        "no discard route for {prefix} in the kernel route log"
                    )),
                    Some(d) if d > p.block_latency => Err(format!(
                        "discard route after {d:.3}s > {}s",
                        p.block_latency
                    )),
                    Some(_) => Ok(()),
                };
                self.check(
                    id::FIB_BLOCK_DEADLINE,
                    &cy.context,
                    r,
                    vec!["logs/fibmon.log".into()],
                );
                let r = match m.fib_unblock {
                    None => Err(format!("no deletion of {prefix} in the kernel route log")),
                    Some(d) if d > p.unblock_latency => {
                        Err(format!("removed after {d:.3}s > {}s", p.unblock_latency))
                    }
                    Some(_) => Ok(()),
                };
                self.check(
                    id::FIB_UNBLOCK_DEADLINE,
                    &cy.context,
                    r,
                    vec!["logs/fibmon.log".into()],
                );
            }

            if let Some(s) = &streams {
                let probes = s
                    .by_dst
                    .get(&cy.target.to_string())
                    .map_or(&[][..], Vec::as_slice);
                let w = probe::block_window(probes, cy.t_block, t_unblock);
                m.traffic_blocked_within = w.effective_within;
                let r = if w.sent == 0 {
                    Err("no target probe was sent while blocked".to_owned())
                } else {
                    match w.effective_within {
                        None => Err(format!(
                            "all {} target probes arrived while blocked",
                            w.sent
                        )),
                        Some(d) if d > p.block_latency => Err(format!(
                            "traffic stopped only after {d:.3}s > {}s",
                            p.block_latency
                        )),
                        Some(_) if w.delivered_after_block > 0 => Err(format!(
                            "{} target probes arrived after the block took effect",
                            w.delivered_after_block
                        )),
                        Some(_) => Ok(()),
                    }
                };
                self.check(id::TARGET_BLOCKED, &cy.context, r, ev.clone());
                let w = probe::unblock_window(probes, t_unblock, next);
                m.traffic_restored_within = w.restored_within;
                let r = if w.sent == 0 {
                    Err("no target probe was sent after the withdrawal".to_owned())
                } else {
                    match w.restored_within {
                        None => Err(format!(
                            "none of {} target probes arrived after the withdrawal",
                            w.sent
                        )),
                        Some(d) if d > p.unblock_latency => Err(format!(
                            "traffic restored only after {d:.3}s > {}s",
                            p.unblock_latency
                        )),
                        Some(_) if w.lost_after_restore > 0 => Err(format!(
                            "{} target probes lost after restoration",
                            w.lost_after_restore
                        )),
                        Some(_) => Ok(()),
                    }
                };
                self.check(id::TARGET_RESTORED, &cy.context, r, ev.clone());
            }
            self.measurements.push(m);
        }

        if let (Some(s), Some((b0, _))) = (&streams, self.baseline) {
            let mut bad = Vec::new();
            for pair in pairs() {
                let probes = s
                    .by_dst
                    .get(&pair.control.to_string())
                    .map_or(&[][..], Vec::as_slice);
                let (sent, lost) = probe::losses(probes, b0, end);
                if sent == 0 || lost > 0 {
                    bad.push(format!("{}: {lost} of {sent} lost", pair.control));
                }
            }
            let r = if bad.is_empty() {
                Ok(())
            } else {
                Err(bad.join("; "))
            };
            self.check(id::CONTROL_UNAFFECTED, "", r, ev);
        }
    }
}

/// What pathvectord must have sent, as the router holds it: an eBGP route
/// originated by the speaker carries only the speaker's AS (RFC 4271
/// §5.1.2), the block community as given, and it was learned from the
/// speaker and is usable.
fn check_block_route(r: &BgpRoute, peer: IpAddr) -> Result<(), String> {
    let mut bad = Vec::new();
    if r.as_path != [SPEAKER_AS] || r.as_path_has_non_sequence {
        bad.push(format!("AS_PATH {:?}, expected [{SPEAKER_AS}]", r.as_path));
    }
    if !r.communities.iter().any(|c| c == BLOCK_COMMUNITY) {
        bad.push(format!(
            "communities {:?} lack {BLOCK_COMMUNITY}",
            r.communities
        ));
    }
    if r.peer != Some(peer) {
        bad.push(format!("learned from {:?}, expected {peer}", r.peer));
    }
    if !r.valid || !r.best {
        bad.push(format!("valid {} best {}", r.valid, r.best));
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("; "))
    }
}

fn check_fib(routes: &[KernelRoute], prefix: Prefix, present: bool) -> Result<(), String> {
    match (present, routes) {
        (true, [r]) if r.is_discard() => Ok(()),
        (true, []) => Err(format!("no kernel route for {prefix}")),
        (true, rs) => Err(format!("kernel routes for {prefix} do not discard: {rs:?}")),
        (false, []) => Ok(()),
        (false, rs) => Err(format!("kernel still routes {prefix}: {rs:?}")),
    }
}

fn first_line_of(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or(s)
        .trim()
        .to_owned()
}

/// How long any one management RPC may take. A daemon that stalls fails the
/// call, so the run still collects its evidence and tears down.
const GRPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs one RPC (or the connect) under [`GRPC_TIMEOUT`].
async fn grpc<T, E: std::fmt::Display>(
    call: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(GRPC_TIMEOUT, call).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no answer within {}s", GRPC_TIMEOUT.as_secs())),
    }
}

/// The report after `results.json` was written: a run whose record could not
/// be written has no evidence, so it fails, whatever the verdict was.
fn finish_record(mut report: Report, write_errors: &[String]) -> Report {
    if !write_errors.is_empty() {
        let why = write_errors.join("; ");
        println!("  FAIL {} writing the record: {why}", id::COLLECTION);
        report.passed = false;
        report.failures.push(crate::verdict::Failure::Failed {
            id: id::COLLECTION.to_owned(),
            reason: format!("writing the record: {why}"),
        });
    }
    report
}

async fn wait_for_line(path: &std::path::Path, needle: &str, timeout: f64) -> Result<(), String> {
    let deadline = now() + timeout;
    loop {
        if std::fs::read_to_string(path).is_ok_and(|s| s.contains(needle)) {
            return Ok(());
        }
        if now() > deadline {
            let err = std::fs::read_to_string(path.with_extension("stderr")).unwrap_or_default();
            return Err(format!(
                "no {needle} line in {} after {timeout}s: {}",
                path.display(),
                err.trim()
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[derive(Serialize)]
struct Record<'a> {
    schema: &'static str,
    scenario: &'static str,
    scenario_version: u32,
    lab: &'a str,
    router: &'a str,
    control: Control,
    fault: Option<Fault>,
    params: &'a Params,
    interrupted: Option<&'a str>,
    passed: bool,
    failures: &'a [crate::verdict::Failure],
    measurements: &'a [Measurement],
    cycles: &'a [Cycle],
    results: &'a [AssertionResult],
}

/// Environment facts kept in `run.json`.
pub async fn environment(settings: &Settings, lab: &Lab) -> serde_json::Value {
    let repo = settings.repo.display().to_string();
    let commit = first_line("git", &["-C", &repo, "rev-parse", "HEAD"]).await;
    // The dirty flag and the files that make it so; an unreadable status is
    // recorded as such, never as clean.
    let (dirty, dirty_files) = match output("git", &["-C", &repo, "status", "--porcelain"]).await {
        Ok(s) => {
            let files: Vec<String> = s.lines().map(|l| l.trim().to_owned()).collect();
            (
                serde_json::json!(!files.is_empty()),
                serde_json::json!(files),
            )
        }
        Err(e) => (
            serde_json::json!(format!("unknown: {e}")),
            serde_json::json!([]),
        ),
    };
    let image = first_line(
        "docker",
        &["image", "inspect", "-f", "{{.Id}}", &settings.speaker_image],
    )
    .await;
    serde_json::json!({
        "schema": RECORD_SCHEMA,
        "scenario": SCENARIO,
        "scenario_version": SCENARIO_VERSION,
        "lab": lab.name,
        "router": settings.router_kind,
        "topology": settings.lab_dir.display().to_string(),
        "commit": commit,
        "dirty": dirty,
        "dirty_files": dirty_files,
        "speaker_image": settings.speaker_image,
        "speaker_image_id": image,
        "control": settings.control,
        "fault": settings.fault,
        "params": settings.params,
        "env": lab.env,
        "started": now(),
        "host": {
            "uname": first_line("uname", &["-a"]).await,
            "uptime": first_line("uptime", &[]).await,
            "nproc": first_line("nproc", &[]).await,
        },
        "tools": {
            "containerlab": output("containerlab", &["version"]).await.unwrap_or_else(|e| e)
                .lines().filter(|l| l.contains("version:") || l.contains("commit:"))
                .map(str::trim).collect::<Vec<_>>().join(", "),
            "docker": first_line("docker", &["version", "-f", "client {{.Client.Version}} server {{.Server.Version}}"]).await,
        },
    })
}

/// Image references and IDs of every node, after deployment.
pub async fn node_images(lab: &Lab) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for node in NODES {
        let c = lab.container(node);
        let v = first_line(
            "docker",
            &["inspect", "-f", "{{.Config.Image}} {{.Image}}", &c],
        )
        .await;
        m.insert((*node).to_owned(), serde_json::Value::String(v));
    }
    serde_json::Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> BgpRoute {
        BgpRoute {
            as_path: vec![SPEAKER_AS],
            as_path_has_non_sequence: false,
            communities: vec![BLOCK_COMMUNITY.to_owned()],
            next_hops: vec!["192.0.2.1".parse().unwrap()],
            valid: true,
            best: true,
            peer: Some(SPEAKER_ADDR.parse().unwrap()),
        }
    }

    fn peer() -> IpAddr {
        SPEAKER_ADDR.parse().unwrap()
    }

    #[test]
    fn the_expected_block_route_passes() {
        assert_eq!(check_block_route(&route(), peer()), Ok(()));
    }

    #[test]
    fn each_wrong_attribute_fails_the_block_route() {
        let mut r = route();
        r.as_path = vec![SPEAKER_AS, SPEAKER_AS];
        assert!(check_block_route(&r, peer()).is_err(), "prepended path");
        let mut r = route();
        r.as_path_has_non_sequence = true;
        assert!(check_block_route(&r, peer()).is_err(), "AS_SET");
        let mut r = route();
        r.communities = vec!["64496:667".into()];
        assert!(check_block_route(&r, peer()).is_err(), "community");
        let mut r = route();
        r.peer = Some("198.51.100.9".parse().unwrap());
        assert!(check_block_route(&r, peer()).is_err(), "peer");
        let mut r = route();
        r.best = false;
        assert!(check_block_route(&r, peer()).is_err(), "not best");
    }

    #[test]
    fn only_a_single_discard_route_is_a_block() {
        let p = Prefix::host("203.0.113.10".parse().unwrap());
        let bh = KernelRoute {
            route_type: "blackhole".into(),
            protocol: Some("bgp".into()),
            gateway: None,
            dev: None,
        };
        let fwd = KernelRoute {
            route_type: "unicast".into(),
            protocol: Some("bgp".into()),
            gateway: Some("203.0.113.10".into()),
            dev: Some("eth3".into()),
        };
        assert!(check_fib(std::slice::from_ref(&bh), p, true).is_ok());
        assert!(check_fib(&[], p, true).is_err());
        assert!(check_fib(std::slice::from_ref(&fwd), p, true).is_err());
        assert!(check_fib(&[bh.clone(), fwd], p, true).is_err());
        assert!(check_fib(&[], p, false).is_ok());
        assert!(check_fib(&[bh], p, false).is_err());
    }

    #[test]
    fn every_control_and_fault_names_a_declared_assertion() {
        for c in [
            Control::DenyImport,
            Control::NoFibInstall,
            Control::NoDiscard,
            Control::NoSession,
            Control::NoCommunity,
            Control::DropSession,
        ] {
            assert!(id::ALL.contains(&c.must_fail().unwrap()), "{c:?}");
        }
        assert_eq!(Control::None.must_fail(), None);
        for f in [
            Fault::KillSender,
            Fault::KillSink,
            Fault::KillCapture,
            Fault::KillFibmon,
            Fault::SkipAssertion,
        ] {
            assert!(id::ALL.contains(&f.must_fail()), "{f:?}");
        }
    }

    #[test]
    fn a_record_that_could_not_be_written_fails_a_passing_run() {
        let mut v = Verdict::new();
        v.declare("x");
        v.record(AssertionResult {
            id: "x".into(),
            context: String::new(),
            outcome: Outcome::Pass,
            decided_at: 0.0,
            evidence: vec![],
        });
        let report = v.finish();
        assert!(report.passed);
        assert!(finish_record(report.clone(), &[]).passed);
        let failed = finish_record(report, &["results.json: disk full".into()]);
        assert!(!failed.passed);
        assert_eq!(failed.failures[0].assertion(), Some(id::COLLECTION));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_rpc_is_a_failure_not_a_hang() {
        let stalled = std::future::pending::<Result<(), String>>();
        let r = grpc(stalled).await;
        assert!(r.unwrap_err().contains("no answer within"));
        let ok = grpc(async { Ok::<_, String>(7) }).await;
        assert_eq!(ok.unwrap(), 7);
    }

    fn failed(id: &str) -> Failure {
        Failure::Failed {
            id: id.to_owned(),
            reason: "r".to_owned(),
        }
    }

    fn missing(id: &str) -> Failure {
        Failure::Missing { id: id.to_owned() }
    }

    #[test]
    fn a_control_counts_only_when_its_assertion_ran_and_failed() {
        let e = Expect::of(Control::DropSession, None);
        assert_eq!(e, Expect::Fail(id::SESSION_CONTINUOUS));
        // Ran and failed: caught.
        assert!(judge_case(e, false, &[failed(id::SESSION_CONTINUOUS)]).is_ok());
        // Deploy broke, so the assertion never ran: not caught.
        let broke = [failed(id::DEPLOY), missing(id::SESSION_CONTINUOUS)];
        let why = judge_case(e, false, &broke).unwrap_err();
        assert!(why.contains("never ran"), "{why}");
        // Failed for another reason only.
        assert!(judge_case(e, false, &[failed(id::FINAL_TCP)]).is_err());
        // Passed.
        assert!(judge_case(e, true, &[]).is_err());
    }

    #[test]
    fn skip_assertion_must_be_exactly_its_target_missing() {
        let e = Expect::of(Control::None, Some(Fault::SkipAssertion));
        assert_eq!(e, Expect::Missing(id::CONTROL_UNAFFECTED));
        assert!(judge_case(e, false, &[missing(id::CONTROL_UNAFFECTED)]).is_ok());
        // Recorded and failed instead of missing.
        assert!(judge_case(e, false, &[failed(id::CONTROL_UNAFFECTED)]).is_err());
        // Missing, but with something else broken too.
        let more = [missing(id::CONTROL_UNAFFECTED), missing(id::FINAL_TCP)];
        assert!(judge_case(e, false, &more).is_err());
        assert!(
            judge_case(
                e,
                false,
                &[missing(id::CONTROL_UNAFFECTED), failed(id::DEPLOY)]
            )
            .is_err()
        );
    }

    #[test]
    fn the_baseline_must_pass_and_faults_must_fail_on_their_assertion() {
        let b = Expect::of(Control::None, None);
        assert_eq!(b, Expect::Pass);
        assert!(judge_case(b, true, &[]).is_ok());
        assert!(judge_case(b, false, &[failed(id::DEPLOY)]).is_err());
        let k = Expect::of(Control::None, Some(Fault::KillSender));
        assert!(judge_case(k, false, &[failed(id::HELPERS)]).is_ok());
        assert!(judge_case(k, false, &[missing(id::HELPERS)]).is_err());
        // no-session's target is the first assertion after deploy.
        let s = Expect::of(Control::NoSession, None);
        let ran = [
            failed(id::SESSION),
            missing(id::API),
            missing(id::ORIGINATE),
        ];
        assert!(judge_case(s, false, &ran).is_ok());
        assert!(judge_case(s, false, &[failed(id::DEPLOY), missing(id::SESSION)]).is_err());
    }
}
