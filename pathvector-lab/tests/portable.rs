//! The labs must run from a fresh clone on any machine: no file under `lab/`
//! or `pathvector-lab/` may name a host path, and every image a topology
//! deploys is either pinned by digest or supplied by the user (the runner
//! checks those exist before deploying). Runs in `cargo test`, no Docker.

use std::path::{Path, PathBuf};

/// Variables that name an image the user provides: the pathvectord image
/// under test (built by `just lab`), and a router image that cannot be
/// redistributed (cEOS; `--router-image`, required by the runner).
const USER_SUPPLIED: &[&str] = &["PV_LAB_SPEAKER_IMAGE", "PV_LAB_ROUTER_IMAGE"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            // Build output and containerlab's per-lab directories are not
            // sources.
            if name != "target" && !name.starts_with("clab-") {
                files(&path, out);
            }
        } else {
            out.push(path);
        }
    }
}

fn sources() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in ["lab", "pathvector-lab"] {
        files(&repo().join(dir), &mut out);
    }
    assert!(out.len() > 10, "found only {} files", out.len());
    out
}

#[test]
fn no_host_paths() {
    // Assembled so that this file does not match itself.
    let needles = [
        format!("/{}/", "home"),
        format!("/{}/", "Users"),
        format!("~{}", "/"),
        format!("{}loads", "Down"),
    ];
    let mut found = Vec::new();
    for path in sources() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue; // binary
        };
        for (n, line) in text.lines().enumerate() {
            for needle in &needles {
                if line.contains(needle.as_str()) {
                    found.push(format!("{}:{}: {needle}", path.display(), n + 1));
                }
            }
        }
    }
    assert!(found.is_empty(), "host paths:\n{}", found.join("\n"));
}

/// The image reference a topology line deploys, if it is an `image:` line.
fn image_of(line: &str) -> Option<&str> {
    line.trim().strip_prefix("image:").map(str::trim)
}

/// Why `image` is not reproducible, or `None` if it is.
fn image_problem(image: &str) -> Option<String> {
    if let Some(inner) = image.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let (var, default) = inner.split_once(":=").unwrap_or((inner, ""));
        if USER_SUPPLIED.contains(&var) || default.contains("@sha256:") {
            return None;
        }
        return Some(format!(
            "{var}'s default {default:?} is not pinned by digest"
        ));
    }
    if image.contains("@sha256:") {
        None
    } else {
        Some(format!("{image:?} is not pinned by digest"))
    }
}

#[test]
fn images_pinned_or_user_supplied() {
    let mut found = Vec::new();
    let mut seen = 0;
    for path in sources() {
        if !path.to_string_lossy().ends_with(".clab.yml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("topology");
        for (n, line) in text.lines().enumerate() {
            if let Some(image) = image_of(line) {
                seen += 1;
                if let Some(problem) = image_problem(image) {
                    found.push(format!("{}:{}: {problem}", path.display(), n + 1));
                }
            }
        }
    }
    assert!(seen >= 12, "only {seen} image lines found");
    assert!(found.is_empty(), "images:\n{}", found.join("\n"));
}

#[test]
fn the_image_rule_rejects_tags() {
    assert!(image_problem("nicolaka/netshoot:latest").is_some());
    assert!(image_problem("${PV_LAB_HOST_IMAGE:=nicolaka/netshoot:latest}").is_some());
    assert!(image_problem("${PV_LAB_HOST_IMAGE:=nicolaka/netshoot@sha256:00}").is_none());
    assert!(image_problem("${PV_LAB_SPEAKER_IMAGE:=pathvector-e2e:latest}").is_none());
    assert!(image_problem("quay.io/frrouting/frr@sha256:00").is_none());
}
