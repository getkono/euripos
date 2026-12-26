//! Building `examples/baseline.rs` at a git revision.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::command::{output, run};

/// The client one side runs. These follow from its revision, so two sides may
/// differ in them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Side {
    /// The revision as it was asked for, for example `v0.1.0`.
    pub(crate) revision: String,
    pub(crate) commit: String,
    pub(crate) cargo_lock_sha256: String,
}

/// Builds the baseline program at `revision`, from a clean export of the
/// commit with its own `Cargo.lock`, under `dir`. `root` is the top of the
/// repository. Every revision builds with the toolchain of this checkout,
/// whatever its `rust-toolchain.toml` says.
pub(crate) fn build(revision: &str, root: &Path, dir: &Path) -> Result<(Side, PathBuf)> {
    let commit = output(
        "git",
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{revision}^{{commit}}"),
        ],
    )
    .map_err(|_| format!("`{revision}` is not a commit in this repository"))?;
    let source = export(&commit, root, dir)?;
    let toolchain = match env::var("RUSTUP_TOOLCHAIN") {
        Ok(toolchain) => toolchain,
        Err(_) => output("rustup", &["show", "active-toolchain"])?
            .split_whitespace()
            .next()
            .ok_or("rustup names no active toolchain")?
            .to_owned(),
    };
    let target = dir.join("build").join(&commit);
    eprintln!("netlab: building {revision} ({commit})");
    run(Command::new("cargo")
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "euripos",
            "--example",
            "baseline",
        ])
        .arg("--target-dir")
        .arg(&target)
        .env("RUSTUP_TOOLCHAIN", toolchain)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET")
        .current_dir(&source))?;
    let lock = output(
        "sha256sum",
        &[&source.join("Cargo.lock").display().to_string()],
    )?;
    let side = Side {
        revision: revision.into(),
        commit,
        cargo_lock_sha256: lock.split_whitespace().next().unwrap_or_default().into(),
    };
    Ok((side, target.join("release/examples/baseline")))
}

/// The whole tree of `commit`, exported once under `dir`.
fn export(commit: &str, root: &Path, dir: &Path) -> Result<PathBuf> {
    let source = dir.join("source").join(commit);
    if !source.exists() {
        // Renamed into place once whole, so an interrupted export is redone.
        let partial = dir.join("source").join(format!("{commit}.partial"));
        let _ = fs::remove_dir_all(&partial);
        fs::create_dir_all(&partial)?;
        let archive = partial.with_extension("tar");
        run(Command::new("git")
            .args(["archive", "--output"])
            .arg(&archive)
            .arg(commit)
            // In a subdirectory, `git archive` exports only that.
            .current_dir(root))?;
        run(Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&partial))?;
        fs::remove_file(&archive)?;
        fs::rename(&partial, &source)?;
    }
    Ok(source)
}

// Not on Android, where the tests run on a device without git.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::export;
    use crate::command::output;

    #[test]
    fn a_run_from_a_subdirectory_exports_the_whole_tree() {
        // Cargo runs this test in crates/netlab.
        let root = output("git", &["rev-parse", "--show-toplevel"]).expect("a checkout");
        let commit = output("git", &["rev-parse", "HEAD"]).expect("a commit");
        let dir = std::env::temp_dir().join(format!("netlab-export-{}", std::process::id()));
        let source = export(&commit, Path::new(&root), &dir).expect("export");
        let whole = source.join("Cargo.lock").is_file() && source.join("crates/euripos").is_dir();
        fs::remove_dir_all(&dir).expect("remove");
        assert!(whole);
    }
}
