//! Which build of each image a run starts.
//!
//! Every image the harnesses run is named by a constant such as
//! [`IRONBGPD_IMAGE`] and resolved here to a `name:tag` reference:
//!
//! 1. The image's own variable (see [`IMAGES`]), if set: `name:tag`, or a
//!    bare `name`, which takes the tag from step 2.
//! 2. Otherwise `name:` followed by [`IMAGE_TAG_VARIABLE`]
//!    (`IRONBGP_E2E_IMAGE_TAG`), which the Justfile's image recipes also use
//!    when they tag what they build. `IRONBGP_E2E_IMAGE_TAG=lane-x just
//!    e2e-images` and a test run with the same variable therefore agree.
//! 3. Otherwise `name:latest`, as CI builds.
//!
//! Without a tag of its own, a run used the shared `latest` tags, which a
//! parallel run could rebuild from another branch partway through: the test
//! then ran another build's binary. [`image_reference`] logs the image ID
//! that each reference resolves to, once per test process, so a report can
//! show which build ran.

use std::{collections::BTreeSet, process::Command, sync::Mutex};

use testcontainers::GenericImage;

use crate::{
    BIRD_IMAGE, FRR_IMAGE, GOBGPD_IMAGE, IRONBGPD_IMAGE, MOCK_BGP_AS4PATH_PEER_IMAGE,
    MOCK_BGP_ATTR_PEER_IMAGE, MOCK_BGP_COLLISION_PEER_IMAGE, MOCK_BGP_DIALER_IMAGE,
    MOCK_BGP_FAULT_PEER_IMAGE, MOCK_BGP_GR_PEER_IMAGE, MOCK_BGP_PEER_IMAGE, MOCK_RTR_IMAGE,
    receiving_next_hop::DAEMON_IMAGE_VARIABLE,
};

/// Names the tag every image is built and run under, unless the image's own
/// variable names another. The Justfile's image recipes read it too.
pub const IMAGE_TAG_VARIABLE: &str = "IRONBGP_E2E_IMAGE_TAG";

/// The tag used when [`IMAGE_TAG_VARIABLE`] is unset or empty; CI's tag.
pub const DEFAULT_IMAGE_TAG: &str = "latest";

/// Every image the harnesses run, with the variable that names a
/// replacement for it (`name:tag`, or a bare `name`).
pub const IMAGES: &[(&str, &str)] = &[
    (GOBGPD_IMAGE, "IRONBGP_E2E_GOBGPD_IMAGE"),
    (IRONBGPD_IMAGE, DAEMON_IMAGE_VARIABLE),
    (BIRD_IMAGE, "IRONBGP_E2E_BIRD_IMAGE"),
    (FRR_IMAGE, "IRONBGP_E2E_FRR_IMAGE"),
    (MOCK_RTR_IMAGE, "IRONBGP_E2E_MOCK_RTR_IMAGE"),
    (MOCK_BGP_PEER_IMAGE, "IRONBGP_E2E_MOCK_BGP_PEER_IMAGE"),
    (MOCK_BGP_DIALER_IMAGE, "IRONBGP_E2E_MOCK_BGP_DIALER_IMAGE"),
    (
        MOCK_BGP_FAULT_PEER_IMAGE,
        "IRONBGP_E2E_MOCK_BGP_FAULT_PEER_IMAGE",
    ),
    (
        MOCK_BGP_COLLISION_PEER_IMAGE,
        "IRONBGP_E2E_MOCK_BGP_COLLISION_PEER_IMAGE",
    ),
    (MOCK_BGP_GR_PEER_IMAGE, "IRONBGP_E2E_MOCK_BGP_GR_PEER_IMAGE"),
    (
        MOCK_BGP_ATTR_PEER_IMAGE,
        "IRONBGP_E2E_MOCK_BGP_ATTR_PEER_IMAGE",
    ),
    (
        MOCK_BGP_AS4PATH_PEER_IMAGE,
        "IRONBGP_E2E_MOCK_BGP_AS4PATH_PEER_IMAGE",
    ),
];

/// The `name:tag` a run starts for `image`, one of the constants in
/// [`IMAGES`]. Logs the image ID it resolves to the first time each
/// reference is resolved in this process.
///
/// # Panics
///
/// Panics if `image` is not in [`IMAGES`], or a variable names an invalid tag.
#[must_use]
pub fn image_reference(image: &str) -> String {
    let reference = resolve(image, |name| std::env::var(name).ok());
    log_image_id(&reference);
    reference
}

/// [`image_reference`] as a testcontainers image.
///
/// # Panics
///
/// As [`image_reference`].
pub fn e2e_image(image: &str) -> GenericImage {
    let reference = image_reference(image);
    let (name, tag) = split_reference(&reference).expect("a resolved reference has a tag");
    GenericImage::new(name, tag)
}

/// The resolution rule, with the environment passed in so it can be tested.
///
/// # Panics
///
/// As [`image_reference`].
pub fn resolve(image: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let variable = IMAGES
        .iter()
        .find_map(|&(name, variable)| (name == image).then_some(variable))
        .unwrap_or_else(|| {
            panic!("{image} is not an e2e image; add it to ironbgp_e2e::images::IMAGES")
        });
    let set = |name: &str| lookup(name).filter(|value| !value.is_empty());
    let tag = set(IMAGE_TAG_VARIABLE).unwrap_or_else(|| DEFAULT_IMAGE_TAG.to_owned());
    assert!(
        valid_tag(&tag),
        "{IMAGE_TAG_VARIABLE}={tag:?} is not a valid Docker tag"
    );
    match set(variable) {
        Some(named) => match split_reference(&named) {
            Some((_, named_tag)) => {
                assert!(
                    valid_tag(named_tag),
                    "{variable}={named:?} has an invalid tag"
                );
                named
            }
            None => format!("{named}:{tag}"),
        },
        None => format!("{image}:{tag}"),
    }
}

/// Splits `name:tag`. A colon followed by a `/` belongs to a registry's port,
/// not to a tag.
fn split_reference(reference: &str) -> Option<(&str, &str)> {
    reference
        .rsplit_once(':')
        .filter(|(_, tag)| !tag.contains('/'))
}

/// Docker's tag grammar: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
fn valid_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    tag.len() <= 128
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// References whose image ID this process has already logged.
static LOGGED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Logs `ironbgp-e2e: image <reference> is <id>` the first time `reference`
/// is resolved in this process (nextest runs each test in its own process,
/// so once per test). A missing image is logged too, and left for the
/// container start to report.
fn log_image_id(reference: &str) {
    let first = LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(reference.to_owned());
    if !first {
        return;
    }
    let inspected = Command::new("docker")
        .args(["image", "inspect", "--format", "{{.Id}} {{.Created}}"])
        .arg(reference)
        .output();
    match inspected {
        Ok(out) if out.status.success() => eprintln!(
            "ironbgp-e2e: image {reference} is {}",
            String::from_utf8_lossy(&out.stdout).trim()
        ),
        Ok(out) => eprintln!(
            "ironbgp-e2e: image {reference} could not be inspected: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => eprintln!("ironbgp-e2e: image {reference} could not be inspected: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        DEFAULT_IMAGE_TAG, IMAGE_TAG_VARIABLE, IMAGES, resolve, split_reference, valid_tag,
    };
    use crate::{IRONBGPD_IMAGE, MOCK_BGP_ATTR_PEER_IMAGE};

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    /// With nothing set, every image is `name:latest`, what CI builds.
    #[test]
    fn without_variables_every_image_is_latest() {
        for &(image, _) in IMAGES {
            assert_eq!(resolve(image, env(&[])), format!("{image}:latest"));
        }
        assert_eq!(DEFAULT_IMAGE_TAG, "latest");
    }

    /// An empty variable is treated as unset, not as an empty tag.
    #[test]
    fn an_empty_tag_variable_means_latest() {
        let lookup = env(&[(IMAGE_TAG_VARIABLE, "")]);
        assert_eq!(
            resolve(IRONBGPD_IMAGE, lookup),
            format!("{IRONBGPD_IMAGE}:latest")
        );
    }

    /// The tag variable moves every image, mocks included, to that tag.
    #[test]
    fn the_tag_variable_applies_to_every_image() {
        for &(image, _) in IMAGES {
            assert_eq!(
                resolve(image, env(&[(IMAGE_TAG_VARIABLE, "lane-x")])),
                format!("{image}:lane-x")
            );
        }
    }

    /// An image's own variable wins over the tag variable; a bare name takes
    /// the tag variable's tag.
    #[test]
    fn an_images_own_variable_wins() {
        for &(image, variable) in IMAGES {
            let lookup = env(&[(IMAGE_TAG_VARIABLE, "lane-x"), (variable, "other:abc")]);
            assert_eq!(resolve(image, lookup), "other:abc");
            let lookup = env(&[(IMAGE_TAG_VARIABLE, "lane-x"), (variable, "other")]);
            assert_eq!(resolve(image, lookup), "other:lane-x");
            // Another image's variable does not move this one.
            let others = IMAGES.iter().filter(|&&(name, _)| name != image);
            for &(_, other_variable) in others {
                let lookup = env(&[(other_variable, "other:abc")]);
                assert_eq!(resolve(image, lookup), format!("{image}:latest"));
            }
        }
    }

    /// `IRONBGP_E2E_DAEMON_IMAGE` keeps its meaning.
    #[test]
    fn the_daemon_variable_still_names_the_daemon() {
        let lookup = env(&[("IRONBGP_E2E_DAEMON_IMAGE", "ironbgp-lab:abc123")]);
        assert_eq!(resolve(IRONBGPD_IMAGE, lookup), "ironbgp-lab:abc123");
        let lookup = env(&[("IRONBGP_E2E_MOCK_BGP_ATTR_PEER_IMAGE", "attr:mine")]);
        assert_eq!(resolve(MOCK_BGP_ATTR_PEER_IMAGE, lookup), "attr:mine");
    }

    /// A registry port is not a tag.
    #[test]
    fn a_registry_port_is_not_a_tag() {
        assert_eq!(split_reference("localhost:5000/ironbgp"), None);
        assert_eq!(
            split_reference("localhost:5000/ironbgp:t"),
            Some(("localhost:5000/ironbgp", "t"))
        );
        let lookup = env(&[
            (IMAGE_TAG_VARIABLE, "lane-x"),
            ("IRONBGP_E2E_DAEMON_IMAGE", "localhost:5000/ironbgp"),
        ]);
        assert_eq!(
            resolve(IRONBGPD_IMAGE, lookup),
            "localhost:5000/ironbgp:lane-x"
        );
    }

    #[test]
    fn tags_follow_dockers_grammar() {
        for tag in ["latest", "lane-x", "_a.b-c", "0", &"a".repeat(128)] {
            assert!(valid_tag(tag), "{tag}");
        }
        for tag in ["", "-a", ".a", "a/b", "a:b", "a b", &"a".repeat(129)] {
            assert!(!valid_tag(tag), "{tag}");
        }
    }

    #[test]
    #[should_panic(expected = "is not a valid Docker tag")]
    fn an_invalid_tag_is_refused() {
        let _ = resolve(IRONBGPD_IMAGE, env(&[(IMAGE_TAG_VARIABLE, "lane/x")]));
    }

    #[test]
    #[should_panic(expected = "is not an e2e image")]
    fn an_unlisted_image_is_refused() {
        let _ = resolve("ironbgp-unknown-test", env(&[]));
    }

    /// The Justfile's image recipes and this module must name the same images
    /// and the same tag. Every `-t` the Justfile builds is
    /// `<listed image>:{{e2e-image-tag}}`, every listed image is built, and
    /// `e2e-image-tag` reads [`IMAGE_TAG_VARIABLE`] with
    /// [`DEFAULT_IMAGE_TAG`] as its default.
    #[test]
    fn the_justfile_builds_every_image_under_the_shared_tag() {
        let justfile = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Justfile"),
        )
        .expect("read the Justfile");
        justfile_agrees(&justfile).unwrap();
    }

    /// The agreement check fails on a recipe that still tags `latest`, on a
    /// listed image the Justfile never builds, and on a tag variable with
    /// another name or default.
    #[test]
    fn the_justfile_check_catches_disagreement() {
        let justfile = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Justfile"),
        )
        .expect("read the Justfile");
        let latest = justfile.replacen(
            "-t ironbgp-mock-bgp-attr-peer-test:{{e2e-image-tag}}",
            "-t ironbgp-mock-bgp-attr-peer-test:latest",
            1,
        );
        assert_ne!(latest, justfile, "the control must change the Justfile");
        assert!(justfile_agrees(&latest).is_err());
        let unbuilt = justfile.replacen(
            "-t ironbgp-mock-bgp-attr-peer-test:{{e2e-image-tag}}",
            "",
            1,
        );
        assert_ne!(unbuilt, justfile, "the control must change the Justfile");
        assert!(justfile_agrees(&unbuilt).is_err());
        let renamed = justfile.replacen(
            "env_var_or_default(\"IRONBGP_E2E_IMAGE_TAG\"",
            "env_var_or_default(\"IRONBGP_E2E_TAG\"",
            1,
        );
        assert_ne!(renamed, justfile, "the control must change the Justfile");
        assert!(justfile_agrees(&renamed).is_err());
        let default = justfile.replacen(
            "\"IRONBGP_E2E_IMAGE_TAG\", \"latest\"",
            "\"IRONBGP_E2E_IMAGE_TAG\", \"dev\"",
            1,
        );
        assert_ne!(default, justfile, "the control must change the Justfile");
        assert!(justfile_agrees(&default).is_err());
    }

    /// No harness names a tag of its own: every image goes through
    /// [`super::image_reference`]. Before this, the mock images were started
    /// as `GenericImage::new(NAME, "latest")`, which no variable could move.
    #[test]
    fn no_harness_hardcodes_a_tag() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut found = Vec::new();
        for dir in ["src", "src/bin", "tests"] {
            for entry in std::fs::read_dir(root.join(dir)).expect("read the crate") {
                let path = entry.expect("read the crate").path();
                if path.extension().is_none_or(|e| e != "rs") || path.ends_with("images.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read a source file");
                found.extend(
                    hardcoded_tags(&text).map(|line| format!("{}: {line}", path.display())),
                );
            }
        }
        assert!(
            found.is_empty(),
            "image tags named outside images.rs: {found:#?}"
        );
    }

    /// The code lines of `text` that name the `latest` tag.
    fn hardcoded_tags(text: &str) -> impl Iterator<Item = &str> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .filter(|line| line.contains("\"latest\"") || line.contains(":latest"))
    }

    #[test]
    fn the_hardcoded_tag_check_sees_the_old_call() {
        let old = "        let source = GenericImage::new(MOCK_BGP_ATTR_PEER_IMAGE, \"latest\")";
        assert_eq!(hardcoded_tags(old).count(), 1);
        assert_eq!(
            hardcoded_tags("    .arg(format!(\"{IMAGE}:latest\"))").count(),
            1
        );
        assert_eq!(hardcoded_tags("    // ironbgp-e2e:latest").count(), 0);
    }

    fn justfile_agrees(justfile: &str) -> Result<(), String> {
        let definition = format!(
            "e2e-image-tag := env_var_or_default(\"{IMAGE_TAG_VARIABLE}\", \"{DEFAULT_IMAGE_TAG}\")"
        );
        if !justfile.lines().any(|line| line.trim() == definition) {
            return Err(format!("the Justfile lacks `{definition}`"));
        }
        let mut built = BTreeSet::new();
        let mut words = justfile.split_whitespace();
        while let Some(word) = words.next() {
            if word != "-t" {
                continue;
            }
            let reference = words.next().ok_or("`-t` ends the Justfile")?;
            // The lab recipes tag their own unique image, and the
            // head-to-head images are not the e2e suite's.
            if !reference.starts_with("ironbgp-") {
                continue;
            }
            let (name, tag) =
                split_reference(reference).ok_or(format!("`-t {reference}` has no tag"))?;
            if tag != "{{e2e-image-tag}}" {
                return Err(format!(
                    "`-t {reference}` is not tagged {{{{e2e-image-tag}}}}"
                ));
            }
            if !IMAGES.iter().any(|&(image, _)| image == name) {
                return Err(format!("{name} is built but not in IMAGES"));
            }
            built.insert(name);
        }
        for &(image, _) in IMAGES {
            if !built.contains(image) {
                return Err(format!(
                    "{image} is in IMAGES but the Justfile never builds it"
                ));
            }
        }
        Ok(())
    }
}
