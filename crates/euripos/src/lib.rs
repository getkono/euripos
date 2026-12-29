//! euripos is an async HTTP client with a platform-agnostic API that adapts
//! its transport to the network it is on.
//!
//! The crate is pre-release. [`Client`] is the plain baseline every later
//! optimization is measured against: HTTP/1.1 and HTTP/2 on hyper, TLS on
//! rustls with the platform verifier, and four finite timeouts, with no
//! adaptive behaviour. On top of it sit the features an application expects
//! of a reqwest-level client, adaptive only where it says so: redirects
//! ([`ClientBuilder::max_redirects`]), the URL and address a response is from
//! ([`ResponseInfo`]), a cookie store
//! ([`ClientBuilder::cookie_store`]), streaming bodies ([`Body::wrap`],
//! [`Body::chunk`]), JSON ([`Body::from_json`], [`Body::json`]),
//! URL-encoded forms ([`Body::from_form`]), `multipart/form-data` ([`Form`]),
//! HTTP proxies with Basic credentials ([`Proxy`]), private root certificates and client certificates
//! ([`Certificate`], [`Identity`]), retries of idempotent requests, off by
//! default ([`ClientBuilder::max_retries`]), racing the addresses of a server,
//! off by default ([`ClientBuilder::happy_eyeballs`]), HTTP/2 connections set
//! up for the network, off by default ([`ClientBuilder::adaptive_http2`]), and response
//! decompression behind the `gzip`, `brotli` and `zstd` features. Requests and
//! responses are the [`http`] crate's types, re-exported so the versions always match:
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use euripos::http::Request;
//! use euripos::{Client, ErrorKind, TimeoutKind};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = Client::builder()
//!     .connect_timeout(Duration::from_secs(5))
//!     .build();
//! let request = Request::get("https://example.com/").body(())?;
//! match client.send(request).await {
//!     Ok(response) => println!("{}", response.status()),
//!     Err(error) if error.kind() == ErrorKind::Timeout(TimeoutKind::Connect) => {
//!         eprintln!("no connection within 5s");
//!     }
//!     Err(error) => return Err(error.into()),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Errors are classified by [`ErrorKind`], and what the platform reports about
//! the network is read as [`NetworkFacts`], where every fact may be `Unknown`.
//! [`Client::watch_network_facts`] follows them as they change, and
//! [`Client::network_quality`] says what the client measured on a network.
//! Nothing in this API differs between platforms.

mod body;
mod client;
mod cookies;
mod decompress;
mod dns;
mod error;
mod estimator;
mod facts;
mod json;
mod marker;
mod monitor;
mod multipart;
mod platform;
mod pool;
mod proxy;
mod redirect;
mod retry;
mod timeout;
mod tls;
mod urlencoded;

pub use body::Body;
pub use client::{Client, ClientBuilder, ResponseInfo};
pub use error::{Error, ErrorKind, TimeoutKind};
pub use estimator::NetworkQuality;
pub use facts::{
    Constraint, CostClass, InterfaceKind, IpAvailability, Metering, NetworkFacts, NetworkId,
    ProxyConfig,
};
pub use monitor::NetworkFactsWatcher;
pub use multipart::{Form, Part};
pub use proxy::Proxy;
pub use retry::Idempotent;
pub use tls::{Certificate, Identity};

/// What the device verification suite (`crates/verify`) reads and an
/// application has no use for. Not part of the public API: anything here may
/// change or go in any release.
#[doc(hidden)]
pub mod __verify {
    pub use crate::dns::{HttpsAnswer, https_answer};
}

/// The [`http`](https://docs.rs/http/1) crate, whose `Request` and `Response`
/// this client sends and returns.
pub use http;

/// The parsers of untrusted input, for the fuzz targets of
/// `crates/euripos/fuzz`. No build has it but one with `--cfg fuzzing`, which
/// `cargo fuzz` sets, and the crate's own tests.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod __fuzz {
    type Check = fn(&[u8]);

    /// Each fuzz target, with what it checks of an input. A seed corpus of the
    /// same name is in `crates/euripos/fuzz/seeds`.
    const TARGETS: [(&str, Check); 8] = [
        ("dns_message", crate::dns::message::check),
        ("https_rr", crate::dns::https_rr::check),
        ("location", crate::redirect::check),
        ("netlink", crate::platform::check_netlink),
        ("proxy", crate::proxy::check),
        ("proxy_list", crate::platform::check_proxy_list),
        ("set_cookie", crate::cookies::check),
        ("zstd", |input| crate::decompress::check("zstd", input)),
    ];

    /// Panics where what `target` checks does not hold for `input`.
    pub fn check(target: &str, input: &[u8]) {
        let (_, check) = TARGETS
            .iter()
            .find(|(name, _)| *name == target)
            .expect("a fuzz target");
        check(input);
    }

    #[cfg(test)]
    mod tests {
        use std::path::Path;

        use super::TARGETS;

        #[test]
        fn every_seed_holds_what_its_target_checks() {
            let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
            if !seeds.is_dir() {
                // On a device, or in the published package, which has no
                // fuzz crate.
                return;
            }
            for (target, check) in TARGETS {
                let files = std::fs::read_dir(seeds.join(target)).expect(target);
                let mut count = 0;
                for file in files {
                    let path = file.expect("an entry").path();
                    let seed = std::fs::read(&path).expect("a seed");
                    // These two skip an input whose first line is no URI,
                    // as when a checkout converts the line ends.
                    let read = match target {
                        "location" => crate::redirect::check_input(&seed).is_some(),
                        "set_cookie" => crate::cookies::check_input(&seed).is_some(),
                        _ => true,
                    };
                    assert!(read, "{target} skips {}", path.display());
                    check(&seed);
                    count += 1;
                }
                assert!(count > 0, "{target} has no seed");
            }
        }
    }
}

/// What the property tests share.
#[cfg(test)]
mod property {
    use proptest::prelude::{Strategy, any, prop_oneof};
    use proptest::sample::Index;
    use proptest::test_runner::{Config, RngSeed};

    /// The same cases on every run, so a failure is the change's own; new
    /// inputs are for the fuzz targets to find.
    pub(crate) fn config() -> Config {
        Config {
            cases: 256,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(109),
            ..Config::default()
        }
    }

    /// Any bytes, or `valid` with a few bytes changed and perhaps cut short,
    /// which reaches further into a parser.
    pub(crate) fn bytes(valid: &[u8]) -> impl Strategy<Value = Vec<u8>> + use<> {
        let valid = valid.to_vec();
        let edits = proptest::collection::vec((any::<Index>(), any::<u8>()), 0..4);
        let near = (edits, proptest::option::of(any::<Index>())).prop_map(move |(edits, cut)| {
            let mut bytes = valid.clone();
            for (at, byte) in edits {
                let at = at.index(bytes.len());
                bytes[at] = byte;
            }
            if let Some(cut) = cut {
                bytes.truncate(cut.index(bytes.len()));
            }
            bytes
        });
        prop_oneof![proptest::collection::vec(any::<u8>(), 0..512), near]
    }
}
