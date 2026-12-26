//! Running the tools the lab is built from.

use std::ffi::OsStr;
use std::process::{Command, Stdio};

use crate::Result;

/// The programs every batch needs, and where Fedora packages them.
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

/// Fails naming every tool that is not on `PATH`. A smoke run does without
/// `sudo`.
pub(crate) fn check_tools(smoke: bool) -> Result<()> {
    let toolchain_named = std::env::var_os("RUSTUP_TOOLCHAIN").is_some();
    check(
        &std::env::var_os("PATH").unwrap_or_default(),
        &needed(smoke, toolchain_named),
    )
}

fn needed(smoke: bool, toolchain_named: bool) -> Vec<(&'static str, &'static str)> {
    let mut tools = TOOLS.to_vec();
    if !smoke {
        tools.push(("sudo", "sudo"));
    }
    if !toolchain_named {
        tools.push(("rustup", "rustup"));
    }
    tools
}

fn check(path: &OsStr, tools: &[(&str, &str)]) -> Result<()> {
    let missing: Vec<String> = tools
        .iter()
        .filter(|(tool, _)| !std::env::split_paths(path).any(|dir| dir.join(tool).is_file()))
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

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{check, needed};

    #[test]
    fn every_missing_tool_is_named_before_a_batch() {
        let missing = |smoke, toolchain_named| {
            check(OsStr::new(""), &needed(smoke, toolchain_named))
                .expect_err("nothing is on an empty path")
                .to_string()
        };
        let all = missing(false, false);
        for tool in ["tc (package iproute-tc)", "sudo (package sudo)", "rustup ("] {
            assert!(all.contains(tool), "{all}");
        }
        let fewest = missing(true, true);
        assert!(!fewest.contains("sudo"), "{fewest}");
        assert!(!fewest.contains("rustup ("), "{fewest}");
    }
}
