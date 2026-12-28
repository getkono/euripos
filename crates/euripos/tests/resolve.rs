//! `ClientBuilder::resolve`: a host is connected to at the addresses given
//! for it, and is otherwise the host of the request.
//!
//! No name here resolves: `.test` is reserved (RFC 6761).

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use euripos::http::{Request, header};
use euripos::{Certificate, Client, ClientBuilder, Error, ErrorKind, Proxy};
use rustls::ServerConfig;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The most any request in these tests may take.
const BOUND: Duration = Duration::from_secs(20);

fn client() -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .connect_timeout(BOUND)
        .total_timeout(BOUND)
}

/// The response body a client gets for `uri`: from the servers here, the
/// request line and `Host` that reached them.
async fn get(client: &Client, uri: &str) -> Result<String, Error> {
    let request = Request::get(uri).body(()).expect("a request");
    client.send(request).await?.into_body().text().await
}

/// Reads one request and answers it with its request line and `Host`, or, for
/// the path `/to/HOST`, with a redirect to `http://HOST/`.
///
/// The answer says the connection closes. The client may see the end of the
/// stream late, and a request it wrote to that connection before then fails.
async fn answer(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    let head = String::from_utf8(head).expect("the head is ASCII");
    let line = head.lines().next().expect("a request line");
    let host = head
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("a Host");
    let response = if let Some(to) = line.strip_prefix("GET /to/") {
        let to = to.split(' ').next().expect("a host");
        format!(
            "HTTP/1.1 302 Found\r\n{}: http://{to}/\r\ncontent-length: 0\r\n\
             connection: close\r\n\r\n",
            header::LOCATION
        )
    } else {
        let body = format!("{line} for {host}");
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

/// A server on this host.
async fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer(stream));
        }
    });
    address
}

/// An address on this host nothing listens on.
///
/// A port just freed would not do: the system may give it to a test that runs
/// beside this one, or to the client's own end of the connection, which then
/// opens. It never hands out port 1.
fn closed() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1))
}

/// `address` with port 0.
fn portless(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip(), 0)
}

#[tokio::test]
async fn a_pinned_host_is_connected_to_at_its_address_on_the_port_of_the_uri() {
    let server = server().await;
    let port = server.port();
    let client = client()
        .resolve("Pinned.Test", [portless(server)])
        .resolve("other.test", [closed()])
        .build();
    for host in ["pinned.test", "PINNED.test", "pinned.test."] {
        let body = get(&client, &format!("http://{host}:{port}/")).await;
        assert_eq!(
            body.expect("connected"),
            format!("GET / HTTP/1.1 for {host}:{port}")
        );
    }
    // The port of the URI wins over that of the address.
    let body = get(&client, &format!("http://other.test:{port}/")).await;
    assert_eq!(
        body.expect("connected"),
        format!("GET / HTTP/1.1 for other.test:{port}")
    );
}

#[tokio::test]
async fn the_port_of_an_address_stands_in_for_the_default_port() {
    let client = client().resolve("pinned.test", [server().await]).build();
    for uri in ["http://pinned.test/", "http://pinned.test:80/"] {
        let body = get(&client, uri).await.expect("connected");
        assert!(body.starts_with("GET / HTTP/1.1 for pinned.test"), "{body}");
    }
}

#[tokio::test]
async fn the_next_address_is_tried_when_one_fails() {
    for happy_eyeballs in [false, true] {
        let client = client()
            .happy_eyeballs(happy_eyeballs)
            .resolve("pinned.test", [closed(), server().await])
            .build();
        let body = get(&client, "http://pinned.test/").await;
        assert_eq!(
            body.expect("the second connects"),
            "GET / HTTP/1.1 for pinned.test"
        );
    }
}

#[tokio::test]
async fn the_last_addresses_given_hold_and_none_fails_the_request() {
    let server = server().await;
    let none = client()
        .resolve("pinned.test", [server])
        .resolve("PINNED.test.", [])
        .build();
    let error = get(&none, "http://pinned.test/").await;
    assert_eq!(error.expect_err("no address").kind(), ErrorKind::Connect);
    // `localhost` would resolve.
    let none = client().resolve("localhost", []).build();
    let uri = format!("http://localhost:{}/", server.port());
    let error = get(&none, &uri).await;
    assert_eq!(error.expect_err("no address").kind(), ErrorKind::Connect);

    let one = client()
        .resolve("pinned.test", [])
        .resolve("pinned.test", [server])
        .build();
    assert!(get(&one, "http://pinned.test/").await.is_ok());
}

#[tokio::test]
async fn a_redirect_to_a_pinned_host_goes_to_its_address() {
    let client = client()
        .resolve("first.test", [server().await])
        .resolve("second.test", [server().await])
        .build();
    let body = get(&client, "http://first.test/to/second.test").await;
    assert_eq!(body.expect("redirected"), "GET / HTTP/1.1 for second.test");
}

#[tokio::test]
async fn behind_a_proxy_the_name_of_the_proxy_is_the_one_pinned() {
    let proxy = Proxy::new("http://proxy.test").expect("a proxy");
    let client = client()
        .proxy(proxy)
        .resolve("proxy.test", [server().await])
        .resolve("pinned.test", [closed()])
        .build();
    let body = get(&client, "http://pinned.test/").await;
    assert_eq!(
        body.expect("through the proxy"),
        "GET http://pinned.test/ HTTP/1.1 for pinned.test"
    );
}

/// A TLS server with a certificate for `name`: its address, that certificate
/// as a root, and the names clients asked for.
async fn tls_server(name: &str) -> (SocketAddr, Vec<Certificate>, Arc<Mutex<Vec<String>>>) {
    // For the client, in a build with no `crypto-*` feature.
    let _ = default_provider().install_default();
    let key = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("a certificate");
    let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .with_no_client_auth()
        .with_single_cert(vec![key.cert.der().clone()], private.into())
        .expect("the key matches the certificate");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("an address");
    let asked = Arc::new(Mutex::new(Vec::new()));
    let names = asked.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            // A client that refuses the certificate ends the handshake.
            if let Ok(tls) = acceptor.accept(tcp).await {
                let name = tls.get_ref().1.server_name().unwrap_or_default();
                names.lock().expect("the names").push(name.to_owned());
                let _ = answer(tls).await;
            }
        }
    });
    let roots = Certificate::from_pem(key.cert.pem().as_bytes()).expect("a root");
    (address, roots, asked)
}

#[tokio::test]
async fn tls_still_verifies_the_host_of_the_request() {
    let (server, roots, asked) = tls_server("pinned.test").await;
    let client = client()
        .only_root_certificates(roots)
        .resolve("pinned.test", [server])
        .resolve("other.test", [server])
        .build();
    let body = get(&client, "https://pinned.test/").await;
    assert_eq!(
        body.expect("the certificate is for this host"),
        "GET / HTTP/1.1 for pinned.test"
    );
    assert_eq!(*asked.lock().expect("the names"), ["pinned.test"]);
    // At the same address, whose certificate is not for this one.
    let error = get(&client, "https://other.test/").await;
    assert_eq!(error.expect_err("refused").kind(), ErrorKind::Tls);
}
