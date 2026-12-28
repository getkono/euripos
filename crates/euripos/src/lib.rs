//! euripos is an async HTTP client with a platform-agnostic API that adapts
//! its transport to the network it is on.
//!
//! The crate is pre-release. [`Client`] is the plain baseline every later
//! optimization is measured against: HTTP/1.1 and HTTP/2 on hyper, TLS on
//! rustls with the platform verifier, and four finite timeouts, with no
//! adaptive behaviour. On top of it sit the features an application expects
//! of a reqwest-level client, none of them adaptive: redirects
//! ([`ClientBuilder::max_redirects`]), a cookie store
//! ([`ClientBuilder::cookie_store`]), streaming bodies ([`Body::wrap`],
//! [`Body::chunk`]), JSON ([`Body::from_json`], [`Body::json`]),
//! `multipart/form-data` ([`Form`]), HTTP proxies with Basic credentials
//! ([`Proxy`]), private root certificates and client certificates
//! ([`Certificate`], [`Identity`]), retries of idempotent requests, off by
//! default ([`ClientBuilder::max_retries`]), racing the addresses of a server,
//! off by default ([`ClientBuilder::happy_eyeballs`]), and response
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

pub use body::Body;
pub use client::{Client, ClientBuilder};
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
