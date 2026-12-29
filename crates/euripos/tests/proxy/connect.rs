//! `https` requests, tunnelled through the proxy with `CONNECT`
//! (RFC 9110 §9.3.6), to an origin whose certificate the client trusts.
//! HTTP/2 through a tunnel is tested in `src/client.rs`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use euripos::http::{HeaderMap, HeaderValue, Method, Request, Response, header};
use euripos::{Body, Certificate, Client, ErrorKind, Proxy, TimeoutKind};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::server::{BOUND, client, proxy, silent_proxy, text};

/// An origin on loopback that answers `through the tunnel` over TLS, and the
/// certificate it presents.
async fn tls_origin() -> (u16, Certificate) {
    let provider = rustls::crypto::ring::default_provider();
    // For the client, in a build with no `crypto-*` feature.
    let _ = provider.clone().install_default();
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("a self-signed certificate");
    let root = Certificate::from_der(key.cert.der()).expect("a certificate");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .expect("the key matches the certificate");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = acceptor.accept(tcp).await.expect("a TLS client");
                let service = hyper::service::service_fn(|_request: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Body::from("through the tunnel")))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (port, root)
}

#[tokio::test]
async fn an_https_request_goes_through_a_tunnel_opened_with_the_credentials() {
    let proxy = proxy(|_| 200).await;
    let (port, root) = tls_origin().await;
    let client = Client::builder()
        .total_timeout(BOUND)
        .proxy(
            Proxy::new(&proxy.uri(None))
                .expect("proxy")
                .basic_auth("Aladdin", "open sesame"),
        )
        .only_root_certificates([root])
        .build();
    let response = client
        .send(
            Request::get(format!("https://127.0.0.1:{port}/secret?q"))
                .body(())
                .expect("request"),
        )
        .await
        .expect("the origin answers");
    assert_eq!(text(response).await, "through the tunnel");
    let seen = proxy.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::CONNECT);
    // The proxy sees the origin's authority, never the path.
    assert_eq!(seen[0].target, format!("127.0.0.1:{port}"));
    assert_eq!(seen[0].headers[header::HOST], format!("127.0.0.1:{port}"));
    assert_eq!(
        seen[0].headers[header::PROXY_AUTHORIZATION],
        "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
}

/// A default header may be a credential for the origin, and the `CONNECT` is
/// not encrypted.
#[tokio::test]
async fn default_headers_and_the_user_agent_are_not_sent_in_the_connect() {
    let proxy = proxy(|_| 200).await;
    let (port, root) = tls_origin().await;
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("secret"));
    headers.insert("x-default", HeaderValue::from_static("1"));
    let client = Client::builder()
        .total_timeout(BOUND)
        .proxy(Proxy::new(&proxy.uri(None)).expect("proxy"))
        .only_root_certificates([root])
        .default_headers(headers)
        .user_agent(HeaderValue::from_static("app/1"))
        .build();
    let response = client
        .send(
            Request::get(format!("https://127.0.0.1:{port}/"))
                .body(())
                .expect("request"),
        )
        .await
        .expect("the origin answers");
    assert_eq!(text(response).await, "through the tunnel");
    let seen = proxy.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::CONNECT);
    let names: Vec<_> = seen[0].headers.keys().collect();
    assert_eq!(names, [header::HOST]);
}

#[tokio::test]
async fn a_407_to_the_connect_fails_as_proxy_auth_required() {
    let proxy = proxy(|_| 407).await;
    let client = client(Proxy::new(&proxy.uri(None)).expect("proxy"));
    let error = client
        .send(
            Request::get("https://origin.invalid/")
                .body(())
                .expect("request"),
        )
        .await
        .expect_err("the proxy asks for credentials");
    assert_eq!(error.kind(), ErrorKind::ProxyAuthRequired);
    assert_eq!(proxy.seen().len(), 1);
}

/// The connect timeout covers the `CONNECT` exchange (docs/design/proxy.md):
/// a proxy that accepts the TCP connection and never answers fails the
/// request with a connect timeout, not the total timeout.
#[tokio::test]
async fn a_proxy_that_never_answers_the_connect_times_out_as_connect() {
    const SHORT: Duration = Duration::from_millis(300);
    let (address, received) = silent_proxy().await;
    let client = Client::builder()
        .connect_timeout(SHORT)
        .tls_timeout(BOUND)
        .total_timeout(BOUND)
        .read_stall_timeout(BOUND)
        .proxy(Proxy::new(&format!("http://{address}")).expect("proxy"))
        .build();
    let start = Instant::now();
    let error = tokio::time::timeout(
        BOUND,
        client.send(
            Request::get("https://origin.invalid/")
                .body(())
                .expect("request"),
        ),
    )
    .await
    .expect("the connect timeout fired within the test's bound")
    .expect_err("the proxy never answers the CONNECT");
    let elapsed = start.elapsed();
    assert_eq!(
        error.kind(),
        ErrorKind::Timeout(TimeoutKind::Connect),
        "{error:?}"
    );
    assert!(
        elapsed >= SHORT,
        "fired after {elapsed:?}, before its timeout of {SHORT:?}"
    );
    // The stall is in the CONNECT exchange: the TCP connection was made and
    // the request sent.
    let received = received.lock().expect("the record").clone();
    assert!(
        received.starts_with(b"CONNECT origin.invalid:443 "),
        "{:?}",
        String::from_utf8_lossy(&received)
    );
}

#[tokio::test]
async fn a_tunnel_the_proxy_refuses_fails_as_connect() {
    let proxy = proxy(|_| 403).await;
    let client = client(Proxy::new(&proxy.uri(None)).expect("proxy"));
    let error = client
        .send(
            Request::get("https://origin.invalid/")
                .body(())
                .expect("request"),
        )
        .await
        .expect_err("the proxy refuses the tunnel");
    assert_eq!(error.kind(), ErrorKind::Connect);
}
