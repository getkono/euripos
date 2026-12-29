//! A loopback server that answers each request with a handler over the
//! suite's protocol, a client that reaches it, and what the tests read
//! requests and responses with.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use euripos::http::{HeaderMap, Request, Response, Version};
use euripos::{Body, Certificate, Client};
use http_body::Body as _;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::PROTOCOL;
use crate::Protocol;

/// The most any request in these tests may take.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

/// A request as the server received it, its body read in full and its
/// trailers, where it had any, in the extensions as [`Trailers`].
pub(crate) type Received = Request<Bytes>;

/// The trailers a request arrived with.
#[derive(Debug, Clone)]
pub(crate) struct Trailers(pub(crate) HeaderMap);

/// What the HTTP/2 servers accept TLS with, and the root their certificate
/// chains to. One for the whole suite: making a key takes longer than a
/// handshake.
static TLS: LazyLock<(TlsAcceptor, Certificate)> = LazyLock::new(|| {
    let key = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()])
        .expect("a self-signed certificate");
    let root = Certificate::from_der(key.cert.der()).expect("a certificate");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .expect("the key matches the certificate");
    config.alpn_protocols = vec![b"h2".to_vec()];
    (TlsAcceptor::from(Arc::new(config)), root)
});

/// Starts a server on loopback whose every response is `handler`'s answer
/// to the request, and returns its address.
pub(crate) async fn serve<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Received) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    let handler = handler.clone();
                    async move {
                        // The suite tests the protocol it says it does.
                        assert_eq!(request.version() == Version::HTTP_2, is_http2());
                        let (mut parts, body) = request.into_parts();
                        let (body, trailers) = read_incoming(body).await?;
                        if let Some(trailers) = trailers {
                            parts.extensions.insert(Trailers(trailers));
                        }
                        Ok::<_, hyper::Error>(handler(Request::from_parts(parts, body)).await)
                    }
                });
                match PROTOCOL {
                    Protocol::Http1 => {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tcp), service)
                            .await;
                    }
                    Protocol::Http2 => {
                        let Ok(tls) = TLS.0.accept(tcp).await else {
                            return;
                        };
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    }
                }
            });
        }
    });
    address
}

/// Whether the suite runs over HTTP/2.
pub(crate) fn is_http2() -> bool {
    PROTOCOL == Protocol::Http2
}

/// The whole of a request body as the server receives it, and its trailers.
/// Fails where the client gives up on the body, which ends the exchange.
async fn read_incoming(mut body: Incoming) -> hyper::Result<(Bytes, Option<HeaderMap>)> {
    let mut out = Vec::new();
    let mut trailers = None;
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        match frame?.into_data() {
            Ok(data) => out.extend_from_slice(&data),
            Err(frame) => trailers = frame.into_trailers().ok(),
        }
    }
    Ok((out.into(), trailers))
}

/// A client that bounds each request by [`BOUND`] and ignores the platform's
/// proxy, so its loopback requests reach the test server whatever proxy the
/// environment names. Over HTTP/2 it trusts the test server's certificate.
pub(crate) fn client(
    configure: impl FnOnce(euripos::ClientBuilder) -> euripos::ClientBuilder,
) -> Client {
    let builder = Client::builder().no_proxy().total_timeout(BOUND);
    configure(match PROTOCOL {
        Protocol::Http1 => builder,
        Protocol::Http2 => {
            // For a build with no `crypto-*` feature.
            let _ = default_provider().install_default();
            builder.only_root_certificates([TLS.1.clone()])
        }
    })
    .build()
}

/// `http://ADDRESS/PATH`, or `https` over HTTP/2.
pub(crate) fn url(address: SocketAddr, path: &str) -> String {
    let scheme = match PROTOCOL {
        Protocol::Http1 => "http",
        Protocol::Http2 => "https",
    };
    format!("{scheme}://{address}{path}")
}

/// A response with `status` and `body`.
pub(crate) fn respond(status: u16, body: impl Into<Body>) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(body.into())
        .expect("a valid response")
}
