//! `ClientBuilder::adaptive_http2`: what a new HTTP/2 connection lets the
//! server send. It runs on the host's real network identity: a host with no
//! network has nothing known about it, so there the test ends early.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use euripos::http::Request;
use euripos::{Certificate, Client, NetworkQuality, Proxy};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// A proxy that opens one tunnel and is the HTTP/2 origin at its end. It
/// closes the connection once it has read the stream window the client gave
/// it, which the task returns.
async fn origin(name: &str) -> (SocketAddr, Certificate, JoinHandle<u32>) {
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
    let window = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("a connection");
        let mut request = [0; 4096];
        let read = stream.read(&mut request).await.expect("a request");
        assert!(request[..read].starts_with(b"CONNECT "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .expect("a tunnel");
        let mut tls = acceptor.accept(stream).await.expect("a handshake");
        // The preface, and the head of the SETTINGS frame that follows it.
        let mut head = [0; 24 + 9];
        tls.read_exact(&mut head).await.expect("the preface");
        assert_eq!(head[24 + 3], 4, "SETTINGS come first");
        let length = u32::from_be_bytes([0, head[24], head[25], head[26]]);
        let mut settings = vec![0; usize::try_from(length).expect("it fits")];
        tls.read_exact(&mut settings).await.expect("the settings");
        // Six bytes each, of which 4 is the initial window size.
        settings
            .as_chunks::<6>()
            .0
            .iter()
            .find(|setting| setting[..2] == [0, 4])
            .and_then(|setting| setting.last_chunk().copied())
            .map(u32::from_be_bytes)
            .expect("a stream window")
    });
    let root = Certificate::from_pem(certified.cert.pem().as_bytes())
        .expect("a certificate")
        .remove(0);
    (address, root, window)
}

/// Through a proxy on this host the request still leaves for the network, as
/// far as the client can tell.
#[tokio::test]
async fn a_connection_gets_the_window_its_network_asks_for_only_when_told_to() {
    for (adaptive, expected) in [(false, 2 << 20), (true, 8_000_000)] {
        let (proxy, root, window) = origin("origin.example").await;
        let client = Client::builder()
            .proxy(Proxy::new(&format!("http://{proxy}")).expect("a proxy"))
            .only_root_certificates([root])
            .adaptive_http2(adaptive)
            .build();
        let Some(network) = client.network_facts().network() else {
            return;
        };
        let known = NetworkQuality::new()
            .with_rtt(Duration::from_millis(100))
            .with_throughput(40_000_000);
        client.seed_network_quality(network, &known);

        let request = Request::get("https://origin.example/")
            .body(())
            .expect("a request");
        client.send(request).await.expect_err("no answer comes");
        assert_eq!(window.await.expect("a window"), expected, "{adaptive}");
    }
}
