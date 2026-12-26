//! The origin every side is measured against: HTTPS with HTTP/2 and HTTP/1.1.
//!
//! - `GET /bytes/N` answers N zero bytes.
//! - `GET /late/MS` answers after MS milliseconds, a long poll.
//! - `POST /sink` reads the body and answers once it has ended.

use std::convert::Infallible;
use std::future::poll_fn;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::Result;

/// The server's settings as the environment record states them.
pub(crate) const SETTINGS: &str = "hyper auto server, h2 and http/1.1 by ALPN, TCP_NODELAY, \
    P-256 leaf under a P-256 CA, rustls default session storage (2 TLS 1.3 tickets, no 0-RTT)";

/// The longest response body served, which bounds a request's `N`.
const MAX_BYTES: u64 = 1 << 30;

static ZEROS: [u8; 1 << 16] = [0; 1 << 16];

/// Serves on `address` until stdin closes, after writing the CA certificate
/// to `ca` and a line to stdout.
pub(crate) fn run(address: SocketAddr, ca: &Path) -> Result<()> {
    let (config, ca_pem) = tls_config(address)?;
    std::fs::write(ca, ca_pem)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let listener = runtime.block_on(TcpListener::bind(address))?;
    // The process that started this one holds stdin open; when it ends, in
    // whatever way, so does the server.
    std::thread::spawn(|| {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        std::process::exit(0);
    });
    println!("ready");
    std::io::stdout().flush()?;
    runtime.block_on(serve(listener, config));
    Ok(())
}

/// A server configuration whose certificate names `address`, and the PEM of
/// the CA that signed it.
fn tls_config(address: SocketAddr) -> Result<(ServerConfig, String)> {
    let mut ca = CertificateParams::new(Vec::new())?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;
    let key = KeyPair::generate()?;
    let leaf = CertificateParams::new([address.ip().to_string()])?.signed_by(&key, &ca)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((config, ca.pem()))
}

async fn serve(listener: TcpListener, config: ServerConfig) {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            // A connection that fails is the client's failure to report.
            if let Ok(tls) = acceptor.accept(tcp).await {
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service_fn(answer))
                    .await;
            }
        });
    }
}

async fn answer(request: Request<Incoming>) -> std::result::Result<Response<Zeros>, Infallible> {
    let path = request.uri().path().to_owned();
    let number = |prefix| {
        path.strip_prefix(prefix)
            .and_then(|n| n.parse::<u64>().ok())
    };
    let (status, length) = if let Some(length) = number("/bytes/").filter(|n| *n <= MAX_BYTES) {
        (StatusCode::OK, length)
    } else if let Some(delay) = number("/late/") {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        (StatusCode::OK, 1)
    } else if path == "/sink" {
        let mut body = request.into_body();
        while let Some(Ok(_)) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {}
        (StatusCode::OK, 0)
    } else {
        (StatusCode::NOT_FOUND, 0)
    };
    let mut response = Response::new(Zeros(length));
    *response.status_mut() = status;
    Ok(response)
}

/// A body of this many zero bytes.
struct Zeros(u64);

impl Body for Zeros {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
        if self.0 == 0 {
            return Poll::Ready(None);
        }
        let length = usize::try_from(self.0).map_or(ZEROS.len(), |left| left.min(ZEROS.len()));
        self.0 -= length as u64;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&ZEROS[..length])))))
    }

    fn is_end_stream(&self) -> bool {
        self.0 == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    use super::{serve, tls_config};

    /// Sends one HTTP/1.1 request and returns the whole response.
    async fn exchange(request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (config, ca) = tls_config(address).expect("a server configuration");
        tokio::spawn(serve(listener, config));
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).expect("PEM"))
            .expect("a CA certificate");
        let client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(address).await.expect("connect");
        let mut tls = TlsConnector::from(Arc::new(client))
            .connect(ServerName::from(address.ip()), tcp)
            .await
            .expect("the CA verifies the leaf");
        tls.write_all(request.as_bytes()).await.expect("send");
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(10), tls.read_to_string(&mut response))
            .await
            .expect("the response ends")
            .expect("read");
        response
    }

    #[tokio::test]
    async fn answers_the_bytes_asked_for() {
        let response =
            exchange("GET /bytes/100000 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await;
        let (head, body) = response.split_once("\r\n\r\n").expect("a head");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body.len(), 100_000);
    }

    #[tokio::test]
    async fn answers_an_upload_once_it_has_ended() {
        let response = exchange(
            "POST /sink HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 3\r\n\r\nabc",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[tokio::test]
    async fn answers_a_long_poll_late_and_an_unknown_path_with_404() {
        let start = Instant::now();
        let response =
            exchange("GET /late/50 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(start.elapsed() >= Duration::from_millis(50));
        let response =
            exchange("GET /bytes/x HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }
}
