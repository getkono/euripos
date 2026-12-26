//! The workloads on reqwest; see the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    netlab_reference::main(netlab_reference::Reqwest::new)
}
