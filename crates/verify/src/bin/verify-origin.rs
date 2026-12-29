//! Serves the suite's `origin` from this machine until it is killed
//! (docs/design/verify.md, "Android app").

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use euripos_verify::serve_origin;

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let [host, authority] = arguments.as_slice() else {
        eprintln!("usage: verify-origin HOST AUTHORITY.pem");
        return ExitCode::from(2);
    };
    let ready = |url: &str| {
        println!("{url}");
        // The reader is a pipe, which is not flushed by the line.
        let _ = std::io::stdout().flush();
    };
    let Err(error) = serve_origin(host, Path::new(authority), ready);
    eprintln!("error: {error}");
    ExitCode::FAILURE
}
