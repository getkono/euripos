//! The reqwest-parity features (docs/design/parity.md) through the public
//! API, each against a loopback server the test starts. One module per
//! feature, and every one of them runs over HTTP/1.1 and over HTTP/2: the
//! same tests, with `server` starting servers of the suite's `PROTOCOL` and
//! making clients that trust them.
#![allow(
    clippy::duplicate_mod,
    reason = "each suite compiles the same tests against its own protocol"
)]

/// What the servers of a suite speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    /// HTTP/1.1 over TCP.
    Http1,
    /// HTTP/2 over TLS, which the client negotiates by ALPN.
    Http2,
}

// `headers` runs over HTTP/1.1 alone so far.
mod headers;
use http1::server;

#[path = "."]
mod http1 {
    const PROTOCOL: crate::Protocol = crate::Protocol::Http1;

    mod body;
    mod cookies;
    mod decompress;
    mod form;
    mod json;
    mod multipart;
    mod redirect;
    pub(crate) mod server;
}

#[path = "."]
mod http2 {
    const PROTOCOL: crate::Protocol = crate::Protocol::Http2;

    mod body;
    mod cookies;
    mod decompress;
    mod form;
    mod json;
    mod multipart;
    mod redirect;
    mod server;
}
