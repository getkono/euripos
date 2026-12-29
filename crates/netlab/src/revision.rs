//! Building the client programs at a git revision.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::command::{output, run};

/// A client program netlab builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    /// euripos, by `examples/baseline.rs`.
    Euripos,
    /// The unmodified hyper-util client of `crates/netlab-reference`.
    HyperUtil,
    /// The reqwest client of `crates/netlab-reference`.
    Reqwest,
}

impl Program {
    /// The clients euripos is compared with.
    pub(crate) const REFERENCES: [Self; 2] = [Self::HyperUtil, Self::Reqwest];

    /// The package it measures, which names a reference's side.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Euripos => "euripos",
            Self::HyperUtil => "hyper-util",
            Self::Reqwest => "reqwest",
        }
    }

    /// The workspace package that holds it, which is also its directory's
    /// name under `crates`.
    fn package(self) -> &'static str {
        match self {
            Self::Euripos => "euripos",
            Self::HyperUtil | Self::Reqwest => "netlab-reference",
        }
    }

    /// Cargo's option for its target, and the target's name.
    fn target(self) -> [&'static str; 2] {
        match self {
            Self::Euripos => ["--example", "baseline"],
            Self::HyperUtil => ["--bin", "reference-hyper-util"],
            Self::Reqwest => ["--bin", "reference-reqwest"],
        }
    }

    /// Where Cargo puts it in a target directory.
    fn artifact(self) -> &'static str {
        match self {
            Self::Euripos => "release/examples/baseline",
            Self::HyperUtil => "release/reference-hyper-util",
            Self::Reqwest => "release/reference-reqwest",
        }
    }
}

/// What a client program was built from. Two sides may differ in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Source {
    /// The revision as it was asked for, for example `v0.1.0`.
    pub(crate) revision: String,
    pub(crate) commit: String,
    pub(crate) cargo_lock_sha256: String,
}

/// Builds `program` at `revision`, from a clean export of the commit with its
/// own `Cargo.lock`, under `dir`. `root` is the top of the repository. Every
/// revision builds with the toolchain of this checkout, whatever its
/// `rust-toolchain.toml` says.
pub(crate) fn build(
    program: Program,
    revision: &str,
    root: &Path,
    dir: &Path,
) -> Result<(Source, PathBuf)> {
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
    check_has(program, revision, &source)?;
    let toolchain = match env::var("RUSTUP_TOOLCHAIN") {
        Ok(toolchain) => toolchain,
        Err(_) => output("rustup", &["show", "active-toolchain"])?
            .split_whitespace()
            .next()
            .ok_or("rustup names no active toolchain")?
            .to_owned(),
    };
    let target = dir.join("build").join(&commit);
    eprintln!(
        "netlab: building {} at {revision} ({commit})",
        program.name()
    );
    run(Command::new("cargo")
        .args(["build", "--release", "--locked", "-p", program.package()])
        .args(program.target())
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
    let built = Source {
        revision: revision.into(),
        commit,
        cargo_lock_sha256: lock.split_whitespace().next().unwrap_or_default().into(),
    };
    Ok((built, target.join(program.artifact())))
}

/// Fails where the exported `source` of `revision` predates `program`.
fn check_has(program: Program, revision: &str, source: &Path) -> Result<()> {
    let package = Path::new("crates").join(program.package());
    if source.join(&package).is_dir() {
        return Ok(());
    }
    Err(format!(
        "`{revision}` has no {} client: it has no {}",
        program.name(),
        package.display()
    )
    .into())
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

    use super::{Program, check_has, export};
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

    #[test]
    fn a_revision_without_the_reference_clients_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!("netlab-has-{}", std::process::id()));
        fs::create_dir_all(dir.join("crates/euripos")).expect("create");
        let euripos = check_has(Program::Euripos, "v0.1.0", &dir);
        let reqwest = check_has(Program::Reqwest, "v0.1.0", &dir);
        fs::remove_dir_all(&dir).expect("remove");
        assert!(euripos.is_ok());
        let error = reqwest.expect_err("refused").to_string();
        assert!(error.contains("`v0.1.0` has no reqwest client"), "{error}");
    }
}
