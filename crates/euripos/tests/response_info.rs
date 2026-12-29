//! `ResponseInfo`: which URL a response is from, and which address answered.

use std::convert::Infallible;
use std::future::{Ready, ready};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use euripos::http::{Method, Request, Response, StatusCode, Version, header};
use euripos::{Body, Certificate, Client, ClientBuilder, Proxy, ResponseInfo};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// The most any request in these tests may take.
const BOUND: Duration = Duration::from_secs(20);

/// The name of the TLS server. No lookup finds it.
const NAME: &str = "origin.test";

fn client() -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .connect_timeout(BOUND)
        .total_timeout(BOUND)
}

/// Sends a `GET` for `uri` and reads the response to its end, so its
/// connection can be used again. Returns the head, what it says of where the
/// response is from, and the body.
async fn get(client: &Client, uri: &str) -> (Response<()>, ResponseInfo, String) {
    let request = Request::get(uri).body(()).expect("a request");
    let response = client.send(request).await.expect("a response");
    let info = response.extensions().get::<ResponseInfo>().cloned();
    let (parts, body) = response.into_parts();
    let body = body.text().await.expect("the body");
    let info = info.expect("every response has it");
    (Response::from_parts(parts, ()), info, body)
}

/// Answers `/to/URL` with a redirect to `URL`, opens the tunnel a `CONNECT`
/// asks for, and answers anything else with the client's address.
fn answer(
    client: SocketAddr,
    request: Request<Incoming>,
) -> Ready<Result<Response<Body>, Infallible>> {
    let response = Response::builder();
    let response = if request.method() == Method::CONNECT {
        let target = request.uri().to_string();
        tokio::spawn(async move {
            let upgraded = hyper::upgrade::on(request).await.expect("a tunnel");
            let mut origin = TcpStream::connect(target).await.expect("the origin");
            let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(upgraded), &mut origin).await;
        });
        response.body(Body::empty())
    } else if let Some(to) = request.uri().to_string().strip_prefix("/to/") {
        response
            .status(StatusCode::FOUND)
            .header(header::LOCATION, to)
            .body(Body::empty())
    } else {
        response.body(Body::from(client.to_string()))
    };
    ready(Ok(response.expect("a valid response")))
}

/// A server on this host, which is also a proxy, over HTTP/1.1.
async fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        while let Ok((tcp, client)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tcp),
                        service_fn(move |request| answer(client, request)),
                    )
                    .with_upgrades()
                    .await;
            });
        }
    });
    address
}

/// A server over HTTP/2, and its certificate, for [`NAME`] and its address, as
/// a root.
async fn http2_server() -> (SocketAddr, Certificate) {
    // For the client, in a build with no `crypto-*` feature.
    let _ = default_provider().install_default();
    let key = rcgen::generate_simple_self_signed([NAME.to_owned(), "127.0.0.1".to_owned()])
        .expect("a certificate");
    let root = Certificate::from_der(key.cert.der()).expect("a root");
    let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .with_no_client_auth()
        .with_single_cert(vec![key.cert.der().clone()], private.into())
        .expect("the key matches the certificate");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        while let Ok((tcp, client)) = listener.accept().await {
            let tls = acceptor.accept(tcp).await.expect("a handshake");
            tokio::spawn(async move {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(move |request| answer(client, request)),
                    )
                    .await;
            });
        }
    });
    (address, root)
}

#[tokio::test]
async fn a_response_names_its_url_and_the_address_that_answered() {
    let server = server().await;
    let client = client().resolve("named.test", [server]).build();
    let mut connections = Vec::new();
    for path in ["/first?a=b", "/second"] {
        let uri = format!("http://named.test{path}");
        let (_, info, connection) = get(&client, &uri).await;
        assert_eq!(info.uri(), uri.as_str());
        assert_eq!(info.remote_addr(), Some(server));
        connections.push(connection);
    }
    assert_eq!(connections[0], connections[1], "one connection for both");
}

#[tokio::test]
async fn after_a_redirect_both_are_of_the_last_hop() {
    let (first, last) = (server().await, server().await);
    let uri = format!("http://{first}/to/http://{last}/end?a=b");
    let (head, info, _) = get(&client().build(), &uri).await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(info.uri(), format!("http://{last}/end?a=b").as_str());
    assert_eq!(info.remote_addr(), Some(last));

    // One that is not followed is itself the response.
    let (head, info, _) = get(&client().max_redirects(0).build(), &uri).await;
    assert_eq!(head.status(), StatusCode::FOUND);
    assert_eq!(info.uri(), uri.as_str());
    assert_eq!(info.remote_addr(), Some(first));
}

#[tokio::test]
async fn the_url_has_no_user_information() {
    let server = server().await;
    let client = client().build();
    let (_, info, _) = get(&client, &format!("http://user:secret@{server}/a?b")).await;
    assert_eq!(info.uri(), format!("http://{server}/a?b").as_str());
    assert!(!format!("{info:?}").contains("secret"));
}

#[tokio::test]
async fn an_http2_response_has_both() {
    let (server, root) = http2_server().await;
    let client = client()
        .only_root_certificates([root])
        .resolve(NAME, [server])
        .build();
    let mut connections = Vec::new();
    for path in ["first", "second"] {
        let uri = format!("https://{NAME}/{path}");
        let (head, info, connection) = get(&client, &uri).await;
        assert_eq!(head.version(), Version::HTTP_2);
        assert_eq!(info.uri(), uri.as_str());
        assert_eq!(info.remote_addr(), Some(server));
        connections.push(connection);
    }
    assert_eq!(connections[0], connections[1], "one connection for both");
}

#[tokio::test]
async fn through_a_proxy_the_address_is_unknown() {
    let (origin, root) = http2_server().await;
    let proxy = Proxy::new(&format!("http://{}", server().await)).expect("a proxy");
    let client = client().only_root_certificates([root]).proxy(proxy).build();
    let (_, info, _) = get(&client, "http://named.test/forwarded").await;
    assert_eq!(info.uri(), "http://named.test/forwarded");
    assert_eq!(info.remote_addr(), None);
    let uri = format!("https://{origin}/tunnelled");
    let (_, info, _) = get(&client, &uri).await;
    assert_eq!(info.uri(), uri.as_str());
    assert_eq!(info.remote_addr(), None);
}
