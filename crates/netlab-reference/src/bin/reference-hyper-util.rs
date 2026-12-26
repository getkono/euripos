//! The workloads on an unmodified hyper-util client; see the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    netlab_reference::main(netlab_reference::HyperUtil::new)
}
