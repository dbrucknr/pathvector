//! The run directory: everything a verdict was decided from.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::exec::run;

/// A run directory, outside the repository.
pub struct RunDir {
    pub root: PathBuf,
    next_obs: u32,
    /// Files that could not be written; any makes the collection fail.
    pub write_errors: Vec<String>,
}

impl RunDir {
    /// Creates `root`, which must not exist yet and must not be inside
    /// `repo` (evidence is never committed by accident).
    ///
    /// # Errors
    ///
    /// When `root` is inside the repository, exists, or cannot be created.
    pub fn create(root: &Path, repo: &Path) -> Result<Self, String> {
        let abs = std::path::absolute(root).map_err(|e| format!("{}: {e}", root.display()))?;
        let repo = repo
            .canonicalize()
            .map_err(|e| format!("{}: {e}", repo.display()))?;
        if abs.starts_with(&repo) {
            return Err(format!(
                "run directory {} is inside the repository {}; choose one outside it",
                abs.display(),
                repo.display()
            ));
        }
        if abs.exists() {
            return Err(format!("run directory {} already exists", abs.display()));
        }
        std::fs::create_dir_all(&abs).map_err(|e| format!("{}: {e}", abs.display()))?;
        Ok(Self {
            root: abs,
            next_obs: 0,
            write_errors: Vec::new(),
        })
    }

    /// Writes `rel` under the run directory and returns `rel`. A failure is
    /// remembered and fails the collection.
    pub fn write(&mut self, rel: &str, contents: impl AsRef<[u8]>) -> String {
        let path = self.root.join(rel);
        let result = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, contents));
        if let Err(e) = result {
            self.write_errors.push(format!("{rel}: {e}"));
        }
        rel.to_owned()
    }

    /// Writes `value` as pretty JSON.
    pub fn write_json(&mut self, rel: &str, value: &impl Serialize) -> String {
        match serde_json::to_vec_pretty(value) {
            Ok(v) => self.write(rel, v),
            Err(e) => {
                self.write_errors.push(format!("{rel}: {e}"));
                rel.to_owned()
            }
        }
    }

    /// Keeps the raw output an assertion was decided from, numbered in
    /// order.
    pub fn observation(&mut self, id: &str, context: &str, ext: &str, raw: &str) -> String {
        self.next_obs += 1;
        let slug: String = format!("{id}-{context}")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let rel = format!("observations/{:04}-{slug}.{ext}", self.next_obs);
        self.write(&rel, raw)
    }

    #[must_use]
    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

/// The first line of a command's output, or why there is none.
pub async fn first_line(program: &str, args: &[&str]) -> String {
    match run(program, args, Duration::from_secs(30)).await {
        Ok(o) if o.success() => o
            .stdout
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_owned(),
        Ok(o) => format!("exit {:?}: {}", o.status, o.stderr.trim()),
        Err(e) => e,
    }
}

/// The whole output of a command, or why there is none.
///
/// # Errors
///
/// When the command cannot run or exits non-zero.
pub async fn output(program: &str, args: &[&str]) -> Result<String, String> {
    let o = run(program, args, Duration::from_secs(60)).await?;
    if o.success() {
        Ok(o.stdout)
    } else {
        Err(format!("exit {:?}: {}", o.status, o.stderr.trim()))
    }
}
