//! A containerlab lab: deploy, inspect, helpers, and a teardown that always
//! runs.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Child;

use crate::exec::{command, run, run_env, run_ok};

const DEPLOY_TIMEOUT: Duration = Duration::from_secs(300);
const DESTROY_TIMEOUT: Duration = Duration::from_secs(180);

/// One deployed (or about to be deployed) lab.
pub struct Lab {
    pub name: String,
    /// The topology file; its binds are relative to its directory.
    pub topology: PathBuf,
    /// Environment the topology file reads (`PV_LAB_*`, `CLAB_LABDIR_BASE`).
    pub env: Vec<(String, String)>,
    deploy_attempted: bool,
    destroyed: bool,
}

impl Lab {
    #[must_use]
    pub fn new(name: String, topology: PathBuf, env: Vec<(String, String)>) -> Self {
        Self {
            name,
            topology,
            env,
            deploy_attempted: false,
            destroyed: false,
        }
    }

    /// The container name containerlab gives `node`.
    #[must_use]
    pub fn container(&self, node: &str) -> String {
        format!("clab-{}-{node}", self.name)
    }

    fn topology_arg(&self) -> String {
        self.topology.display().to_string()
    }

    /// `containerlab deploy`. Returns its combined output for the evidence.
    ///
    /// # Errors
    ///
    /// When the deployment fails or times out.
    pub async fn deploy(&mut self) -> Result<String, String> {
        self.deploy_attempted = true;
        let topo = self.topology_arg();
        let o = run_env(
            "containerlab",
            &["deploy", "-t", &topo],
            &self.env,
            DEPLOY_TIMEOUT,
        )
        .await?;
        let text = format!("{}\n{}", o.stdout, o.stderr);
        if o.success() {
            Ok(text)
        } else {
            Err(format!("containerlab deploy exited {:?}\n{text}", o.status))
        }
    }

    /// `containerlab destroy --cleanup`, then a check that no container of
    /// this lab is left. Safe to call when the deployment failed half way.
    ///
    /// # Errors
    ///
    /// When the destroy fails or a container remains.
    pub async fn destroy(&mut self) -> Result<String, String> {
        if self.destroyed {
            return Ok("already destroyed".into());
        }
        let topo = self.topology_arg();
        let o = run_env(
            "containerlab",
            &["destroy", "-t", &topo, "--cleanup"],
            &self.env,
            DESTROY_TIMEOUT,
        )
        .await?;
        let text = format!("{}\n{}", o.stdout, o.stderr);
        let label = format!("label=containerlab={}", self.name);
        let left = run_ok(
            "docker",
            &["ps", "-aq", "--filter", &label],
            Duration::from_secs(30),
        )
        .await?;
        if !o.success() {
            return Err(format!(
                "containerlab destroy exited {:?}\n{text}",
                o.status
            ));
        }
        if !left.stdout.trim().is_empty() {
            return Err(format!(
                "containers of lab {} remain after destroy: {}",
                self.name,
                left.stdout.split_whitespace().collect::<Vec<_>>().join(" ")
            ));
        }
        self.destroyed = true;
        Ok(text)
    }

    /// The management-network IPv4 address of `node`.
    ///
    /// # Errors
    ///
    /// When docker cannot inspect it or it has no address.
    pub async fn mgmt_ipv4(&self, node: &str) -> Result<String, String> {
        let o = run_ok(
            "docker",
            &[
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                &self.container(node),
            ],
            Duration::from_secs(30),
        )
        .await?;
        o.stdout
            .split_whitespace()
            .next()
            .map(str::to_owned)
            .ok_or_else(|| format!("{node} has no management address"))
    }

    /// `status exit-code restart-count` of `node`'s container.
    ///
    /// # Errors
    ///
    /// When docker cannot inspect it.
    pub async fn state(&self, node: &str) -> Result<String, String> {
        let o = run_ok(
            "docker",
            &[
                "inspect",
                "-f",
                "{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}",
                &self.container(node),
            ],
            Duration::from_secs(30),
        )
        .await?;
        Ok(o.stdout.trim().to_owned())
    }
}

impl Drop for Lab {
    /// The last resort, for a panic: the runner destroys the lab itself on
    /// every other path.
    fn drop(&mut self) {
        if self.deploy_attempted && !self.destroyed {
            eprintln!("pathvector-lab: destroying lab {} on drop", self.name);
            let _ = std::process::Command::new("containerlab")
                .args(["destroy", "-t", &self.topology_arg(), "--cleanup"])
                .envs(self.env.iter().map(|(k, v)| (k, v)))
                .status();
        }
    }
}

/// A long-running helper process inside a lab container, its stdout written
/// to a file in the run directory.
pub struct Helper {
    pub name: String,
    pub container: String,
    /// `pkill -f` pattern that matches it inside the container.
    pub pattern: String,
    pub log: PathBuf,
    child: Child,
}

impl Helper {
    /// Starts `docker exec <container> <args>`.
    ///
    /// # Errors
    ///
    /// When the log cannot be created or docker cannot be started.
    pub fn start(
        name: &str,
        container: &str,
        pattern: &str,
        args: &[&str],
        log: &Path,
    ) -> Result<Self, String> {
        let out = std::fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
        let err = std::fs::File::create(log.with_extension("stderr"))
            .map_err(|e| format!("{}: {e}", log.display()))?;
        let mut all = vec!["exec", container];
        all.extend_from_slice(args);
        let child = command("docker", &all)
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("cannot start helper {name}: {e}"))?;
        Ok(Self {
            name: name.to_owned(),
            container: container.to_owned(),
            pattern: pattern.to_owned(),
            log: log.to_owned(),
            child,
        })
    }

    /// `None` while running, else how it exited.
    pub fn exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(None) => None,
            Ok(Some(s)) => Some(format!("{s}")),
            Err(e) => Some(format!("cannot wait: {e}")),
        }
    }

    /// Asks it to stop with SIGTERM and requires a clean exit within 10 s.
    ///
    /// # Errors
    ///
    /// When it had already exited, or does not exit 0 in time.
    pub async fn stop(&mut self) -> Result<(), String> {
        if let Some(how) = self.exited() {
            return Err(format!("helper {} had already exited: {how}", self.name));
        }
        let _ = run(
            "docker",
            &[
                "exec",
                &self.container,
                "pkill",
                "-TERM",
                "-f",
                &self.pattern,
            ],
            Duration::from_secs(10),
        )
        .await;
        match tokio::time::timeout(Duration::from_secs(10), self.child.wait()).await {
            Err(_) => Err(format!("helper {} did not stop within 10 s", self.name)),
            Ok(Err(e)) => Err(format!("helper {}: {e}", self.name)),
            Ok(Ok(s)) if s.success() => Ok(()),
            Ok(Ok(s)) => Err(format!("helper {} exited {s}", self.name)),
        }
    }
}
