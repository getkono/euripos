//! The Rust reference clients netlab measures euripos beside
//! (docs/design/netlab.md, "Rust reference programs"): the workloads of
//! `crates/euripos/examples/baseline.rs`, run by an unmodified hyper-util
//! client or by reqwest, and the same JSON object of results on stdout.
//!
//! ```text
//! reference-hyper-util <workload> <url> [--requests N] [--concurrency C] [--upload-bytes B]
//! reference-reqwest <workload> <url> [--requests N] [--concurrency C] [--upload-bytes B]
//! ```
//!
//! The workloads, the options and the output are docs/baseline.md's,
//! "Baseline program". `client` is the measured package and `version` the
//! version of it this workspace locks. `errors` counts `Connect` (no
//! connection, a failed TLS handshake included), `Request` (the exchange
//! failed before the response head) and `Body` (the response body broke off).
//!
//! A program exits 0 once the workload has run, whatever the requests did, 1
//! when its client could not be built, and 2 on a usage error.

mod args;
mod clients;
mod report;
mod workload;

pub use args::Args;
pub use clients::{HyperUtil, Reqwest};
pub use workload::{Exchange, Reference, main, run};
