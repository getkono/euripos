//! Running the tools the lab is built from.

use std::process::{Command, Stdio};

use crate::Result;

/// The programs a batch needs, and where Fedora packages them.
const TOOLS: [(&str, &str); 13] = [
    ("cargo", "rustup"),
    ("rustc", "rustup"),
    ("git", "git"),
    ("tar", "tar"),
    ("ip", "iproute"),
    ("tc", "iproute-tc"),
    ("ethtool", "ethtool"),
    ("unshare", "util-linux"),
    ("nsenter", "util-linux"),
    ("setpriv", "util-linux"),
    ("taskset", "util-linux"),
    ("timeout", "coreutils"),
    ("sha256sum", "coreutils"),
];

/// Fails naming every tool that is not on `PATH`.
pub(crate) fn check_tools() -> Result<()> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let missing: Vec<String> = TOOLS
        .iter()
        .filter(|(tool, _)| !std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
        .map(|(tool, package)| format!("{tool} (package {package})"))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("missing tools: {}", missing.join(", ")).into())
    }
}

/// Runs `program` and returns its trimmed stdout.
pub(crate) fn output(program: &str, args: &[&str]) -> Result<String> {
    run(Command::new(program).args(args))
}

/// Runs `command` and returns its trimmed stdout; a failure carries stderr.
pub(crate) fn run(command: &mut Command) -> Result<String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{}: {error}", command.get_program().display()))?;
    if !output.status.success() {
        return Err(format!(
            "{command:?}: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
