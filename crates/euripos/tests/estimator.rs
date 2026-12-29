//! `Client::network_quality` and `Client::seed_network_quality` through the
//! public API, on the host's real network identity. A host with no network
//! has nothing to name an estimate by, so there each test ends early.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use euripos::http::{Request, Response, Version};
use euripos::{Certificate, Client, NetworkQuality, Proxy};
use http_body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::time::Interval;
use tokio_rustls::TlsAcceptor;

/// How many bytes the server sends at a time, and how long it waits before
/// each.
const PIECE: usize = 16 << 10;
const EVERY: Duration = Duration::from_millis(5);
const PIECES: usize = 32;

/// Answers one request on `address` with a body sent at a steady rate, and
/// returns the address it listens on.
async fn serve(address: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind(address).await.expect("bind");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("a connection");
        let mut request = [0; 4096];
        let read = stream.read(&mut request).await.expect("a request");
        assert!(read > 0);
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            PIECE * PIECES
        );
        stream.write_all(head.as_bytes()).await.expect("a head");
        for _ in 0..PIECES {
            tokio::time::sleep(EVERY).await;
            stream.write_all(&[0; PIECE]).await.expect("a piece");
        }
    });
    address
}

/// A body sent at the same rate.
struct Paced {
    ticks: Interval,
    left: usize,
}

impl http_body::Body for Paced {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        ready!(this.ticks.poll_tick(cx));
        this.left -= 1;
        Poll::Ready(Some(Ok(Frame::data(vec![0; PIECE].into()))))
    }
}

/// A proxy that opens one tunnel and is the origin at its end: an HTTP/2
/// server with the certificate returned, answering with a [`Paced`] body.
async fn serve_h2_tunnel(name: &str) -> (SocketAddr, Certificate) {
    // For the client, in a build with no `crypto-*` feature.
    let _ = default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed([name.to_owned()]).expect("a certificate");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports them")
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .expect("the key matches the certificate");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("a connection");
        let mut request = [0; 4096];
        let read = stream.read(&mut request).await.expect("a request");
        assert!(request[..read].starts_with(b"CONNECT "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .expect("a tunnel");
        let tls = acceptor.accept(stream).await.expect("a handshake");
        let service = hyper::service::service_fn(|_: Request<_>| async {
            let body = Paced {
                ticks: tokio::time::interval(EVERY),
                left: PIECES,
            };
            Ok::<_, Infallible>(Response::new(body))
        });
        let _ = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await;
    });
    let root = Certificate::from_pem(certified.cert.pem().as_bytes())
        .expect("a certificate")
        .remove(0);
    (address, root)
}

/// Sends a request for `url`, reads the whole answer, and returns the version
/// it came over.
async fn fetch(client: &Client, url: &str) -> Version {
    let request = Request::get(url).body(()).expect("a request");
    let response = client.send(request).await.expect("an answer");
    let version = response.version();
    let body = response.into_body().bytes().await.expect("a body");
    assert_eq!(body.len(), PIECE * PIECES);
    version
}

/// Through a proxy on this host the request still leaves for the network, as
/// far as the client can tell, so what arrives counts; the round trip to the
/// proxy does not.
#[tokio::test]
async fn a_transfer_gives_a_throughput_for_the_network_it_was_made_on() {
    let proxy = serve((Ipv4Addr::LOCALHOST, 0).into()).await;
    let client = Client::builder()
        .proxy(Proxy::new(&format!("http://{proxy}")).expect("a proxy"))
        .build();
    let Some(network) = client.network_facts().network() else {
        return;
    };
    assert_eq!(client.network_quality(network), NetworkQuality::new());

    fetch(&client, "http://origin.example/").await;

    let quality = client.clone().network_quality(network);
    let throughput = quality.throughput().expect("a throughput");
    // The server is no faster than this, however late its timer is. A client
    // that sees the head late times the rest as faster, hence the margin.
    let most = u64::try_from(PIECE).expect("it fits") * 1000 / 5;
    assert!(throughput > 0 && throughput <= most * 2, "{quality:?}");
    assert_eq!(quality.rtt(), None);
    // Another client has measured nothing.
    assert_eq!(
        Client::new().network_quality(network),
        NetworkQuality::new()
    );
}

#[tokio::test]
async fn a_transfer_over_http2_in_a_tunnel_gives_a_throughput() {
    let (proxy, root) = serve_h2_tunnel("origin.example").await;
    let client = Client::builder()
        .proxy(Proxy::new(&format!("http://{proxy}")).expect("a proxy"))
        .only_root_certificates([root])
        .build();
    let Some(network) = client.network_facts().network() else {
        return;
    };
    let version = fetch(&client, "https://origin.example/").await;
    assert_eq!(version, Version::HTTP_2);
    let quality = client.network_quality(network);
    assert!(quality.throughput().is_some(), "{quality:?}");
}

#[tokio::test]
async fn a_connection_that_does_not_leave_the_host_is_not_measured() {
    let server = serve((Ipv4Addr::LOCALHOST, 0).into()).await;
    let client = Client::builder().no_proxy().build();
    let Some(network) = client.network_facts().network() else {
        return;
    };
    fetch(&client, &format!("http://{server}/")).await;
    assert_eq!(client.network_quality(network), NetworkQuality::new());
}

/// The server listens on the address this host has on its network, so the
/// kernel measures a round trip the client counts.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn a_connection_gives_a_round_trip_time_for_the_network_it_was_made_on() {
    let client = Client::builder().no_proxy().build();
    let Some(network) = client.network_facts().network() else {
        return;
    };
    // Connecting a UDP socket sends nothing: it only picks the address.
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
    if socket.connect((Ipv4Addr::new(8, 8, 8, 8), 53)).is_err() {
        // The network has no IPv4.
        return;
    }
    let host = socket.local_addr().expect("an address").ip();
    let server = serve((host, 0).into()).await;

    fetch(&client, &format!("http://{server}/")).await;

    let rtt = client.network_quality(network).rtt().expect("a round trip");
    assert!(rtt < Duration::from_secs(1), "{rtt:?}");
}

#[test]
fn a_prior_is_what_the_client_knows_until_it_has_measured() {
    let client = Client::new();
    let Some(network) = client.network_facts().network() else {
        return;
    };
    let prior = NetworkQuality::new()
        .with_rtt(Duration::from_millis(80))
        .with_throughput(2_000_000);
    client.seed_network_quality(network, &prior);
    assert_eq!(client.network_quality(network), prior);
    // A second one does not replace the first.
    client.seed_network_quality(network, &NetworkQuality::new().with_throughput(1));
    assert_eq!(client.clone().network_quality(network), prior);
}
