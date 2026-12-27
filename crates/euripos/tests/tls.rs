//! Private root certificates and client certificates (docs/design/tls.md)
//! through the public API, against loopback TLS servers the tests start.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use euripos::http::{Request, Response};
use euripos::{Body, Certificate, Client, ClientBuilder, Error, ErrorKind, Identity};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, RootCertStore, ServerConfig, SupportedProtocolVersion};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The most any request in these tests may take.
const BOUND: Duration = Duration::from_secs(10);

const DAY: Duration = Duration::from_hours(24);

/// A private certificate authority.
struct Ca(CertifiedIssuer<'static, KeyPair>);

impl Ca {
    fn new(name: &str) -> Self {
        let mut params = params(&[]);
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("a key");
        Self(CertifiedIssuer::self_signed(params, key).expect("a root certificate"))
    }

    fn root(&self) -> Vec<Certificate> {
        Certificate::from_pem(self.0.pem().as_bytes()).expect("a root certificate")
    }

    fn store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store.add(self.0.der().clone()).expect("a root certificate");
        store
    }

    /// A certificate this authority issues for `purpose`, and its key.
    fn issue(&self, purpose: ExtendedKeyUsagePurpose) -> (rcgen::Certificate, KeyPair) {
        let mut params = params(&["localhost"]);
        params.extended_key_usages = vec![purpose];
        let key = KeyPair::generate().expect("a key");
        let certificate = params.signed_by(&key, &self.0).expect("a certificate");
        (certificate, key)
    }

    fn identity(&self) -> Identity {
        let (certificate, key) = self.issue(ExtendedKeyUsagePurpose::ClientAuth);
        Identity::from_pem(certificate.pem().as_bytes(), key.serialize_pem().as_bytes())
            .expect("an identity")
    }
}

/// Valid from yesterday for 90 days: Apple's verifier rejects a server
/// certificate that is valid for longer than 825.
fn params(names: &[&str]) -> CertificateParams {
    let names: Vec<_> = names.iter().map(ToString::to_string).collect();
    let mut params = CertificateParams::new(names).expect("the names are valid");
    params.not_before = (SystemTime::now() - DAY).into();
    params.not_after = (SystemTime::now() + 90 * DAY).into();
    params
}

struct Server {
    address: SocketAddr,
    /// What came of each handshake: how many certificates the client
    /// presented, or why it was refused.
    handshakes: Arc<Mutex<Vec<Result<usize, rustls::Error>>>>,
}

impl Server {
    fn handshakes(&self) -> Vec<Result<usize, rustls::Error>> {
        self.handshakes.lock().expect("the record").clone()
    }
}

/// How a server speaks TLS.
struct Tls<'a> {
    /// Who must have issued the client's certificate, when it must present
    /// one.
    clients: Option<&'a Ca>,
    version: &'static SupportedProtocolVersion,
    alpn: &'static [u8],
}

const OPEN: Tls<'static> = Tls {
    clients: None,
    version: &rustls::version::TLS13,
    alpn: b"h2",
};

/// A server whose certificate `ca` issued for `localhost`, answering every
/// request with `hello`.
async fn server(ca: &Ca, tls: Tls<'_>) -> Server {
    // For the client, in a build with no `crypto-*` feature.
    let _ = default_provider().install_default();
    let provider = Arc::new(default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[tls.version])
        .expect("ring supports the version");
    let builder = match tls.clients {
        Some(clients) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(clients.store()), provider)
                .build()
                .expect("a verifier"),
        ),
        None => builder.with_no_client_auth(),
    };
    let (certificate, key) = ca.issue(ExtendedKeyUsagePurpose::ServerAuth);
    let mut config = builder
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("the key matches the certificate");
    config.alpn_protocols = vec![tls.alpn.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let handshakes = Arc::new(Mutex::new(Vec::new()));
    let record = handshakes.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let record = record.clone();
            tokio::spawn(async move {
                let accepted = acceptor.accept(tcp).await;
                let outcome = match &accepted {
                    Ok(tls) => Ok(tls.get_ref().1.peer_certificates().map_or(0, <[_]>::len)),
                    Err(error) => Err(error
                        .get_ref()
                        .and_then(|error| error.downcast_ref::<rustls::Error>())
                        .cloned()
                        .unwrap_or_else(|| rustls::Error::General(error.to_string()))),
                };
                record.lock().expect("the record").push(outcome);
                let Ok(tls) = accepted else {
                    return;
                };
                let service = hyper::service::service_fn(|_request: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Body::from("hello")))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Server {
        address,
        handshakes,
    }
}

/// The body `server` answers a client from `builder` with.
async fn get(builder: ClientBuilder, server: &Server) -> Result<String, Error> {
    let client = builder.no_proxy().total_timeout(BOUND).build();
    let uri = format!("https://localhost:{}/", server.address.port());
    let request = Request::get(uri).body(()).expect("a request");
    client.send(request).await?.into_body().text().await
}

/// What a client from `builder` failed with.
async fn failure(builder: ClientBuilder, server: &Server) -> ErrorKind {
    get(builder, server)
        .await
        .expect_err("the request fails")
        .kind()
}

#[tokio::test]
async fn a_private_ca_is_trusted_only_once_its_root_is_given() {
    let (ca, other) = (Ca::new("servers"), Ca::new("other"));
    let server = server(&ca, OPEN).await;
    assert_eq!(failure(Client::builder(), &server).await, ErrorKind::Tls);
    let only = Client::builder().only_root_certificates(ca.root());
    assert_eq!(get(only, &server).await.expect("trusted"), "hello");
    let wrong = Client::builder().only_root_certificates(other.root());
    assert_eq!(failure(wrong, &server).await, ErrorKind::Tls);
    let none = Client::builder().only_root_certificates([]);
    assert_eq!(failure(none, &server).await, ErrorKind::Tls);
}

#[tokio::test]
async fn an_extra_root_is_trusted_beside_the_platforms() {
    let (ca, other) = (Ca::new("servers"), Ca::new("other"));
    let server = server(&ca, OPEN).await;
    let wrong = Client::builder().extra_root_certificates(other.root());
    assert_eq!(failure(wrong, &server).await, ErrorKind::Tls);
    let extra = Client::builder().extra_root_certificates(ca.root());
    let response = get(extra, &server).await;
    if cfg!(target_os = "android") {
        // The test binaries run outside any app, so the platform's verifier,
        // which is asked first, is unavailable.
        let error = response.expect_err("no android context");
        assert_eq!(error.kind(), ErrorKind::Tls);
    } else {
        assert_eq!(response.expect("trusted"), "hello");
    }
}

#[tokio::test]
async fn the_last_choice_of_roots_wins() {
    let (ca, other) = (Ca::new("servers"), Ca::new("other"));
    let server = server(&ca, OPEN).await;
    let last = Client::builder()
        .extra_root_certificates(other.root())
        .only_root_certificates(other.root())
        .only_root_certificates(ca.root());
    assert_eq!(get(last, &server).await.expect("trusted"), "hello");
    let replaced = Client::builder()
        .only_root_certificates(ca.root())
        .extra_root_certificates(other.root());
    assert_eq!(failure(replaced, &server).await, ErrorKind::Tls);
}

/// rustls-platform-verifier reads the platform's roots from the file
/// `SSL_CERT_FILE` names, where it is set. The server runs here, and the
/// clients in a second process of this test whose platform trusts its CA.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn extra_roots_keep_the_platforms_and_only_roots_drop_them() {
    const PORT: &str = "EURIPOS_TEST_TLS_PORT";
    const NAME: &str = "extra_roots_keep_the_platforms_and_only_roots_drop_them";
    if let Ok(port) = std::env::var(PORT) {
        let _ = default_provider().install_default();
        let port: u16 = port.parse().expect("a port");
        let server = Server {
            address: ([127, 0, 0, 1], port).into(),
            handshakes: Arc::default(),
        };
        let other = Ca::new("other");
        let platform = Client::builder();
        assert_eq!(get(platform, &server).await.expect("trusted"), "hello");
        let extra = Client::builder().extra_root_certificates(other.root());
        assert_eq!(get(extra, &server).await.expect("trusted"), "hello");
        let only = Client::builder().only_root_certificates(other.root());
        assert_eq!(failure(only, &server).await, ErrorKind::Tls);
        return;
    }
    let ca = Ca::new("servers");
    let server = server(&ca, OPEN).await;
    let roots = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("platform-roots-{}.pem", std::process::id()));
    std::fs::write(&roots, ca.0.pem()).expect("the platform's roots");
    let mut second = std::process::Command::new(std::env::current_exe().expect("this binary"));
    second
        .args(["--exact", NAME])
        .env(PORT, server.address.port().to_string())
        .env("SSL_CERT_FILE", &roots)
        .env_remove("SSL_CERT_DIR");
    let output = tokio::task::spawn_blocking(move || second.output())
        .await
        .expect("the second process is waited for")
        .expect("the second process runs");
    std::fs::remove_file(&roots).expect("the platform's roots");
    assert!(output.status.success(), "{output:?}");
    // The first two clients were answered: the second process ran the test.
    assert_eq!(server.handshakes()[..2], [Ok(0), Ok(0)]);
}

#[tokio::test]
async fn a_server_that_requires_a_client_certificate_gets_the_identity() {
    let (ca, clients) = (Ca::new("servers"), Ca::new("clients"));
    for version in rustls::ALL_VERSIONS {
        for alpn in [&b"h2"[..], b"http/1.1"] {
            let tls = Tls {
                clients: Some(&clients),
                version,
                alpn,
            };
            let server = server(&ca, tls).await;
            let builder = Client::builder()
                .only_root_certificates(ca.root())
                .identity(clients.identity());
            assert_eq!(get(builder, &server).await.expect("accepted"), "hello");
            assert_eq!(server.handshakes(), [Ok(1)]);
        }
    }
}

/// A server that asks for no certificate is not sent one.
#[tokio::test]
async fn a_server_that_asks_for_no_certificate_does_not_see_the_identity() {
    let ca = Ca::new("servers");
    let server = server(&ca, OPEN).await;
    let builder = Client::builder()
        .only_root_certificates(ca.root())
        .identity(ca.identity());
    assert_eq!(get(builder, &server).await.expect("accepted"), "hello");
    assert_eq!(server.handshakes(), [Ok(0)]);
}

/// Over TLS 1.2 the refusal ends the handshake; over TLS 1.3 the client's
/// side of it has ended by then, and the refusal breaks the exchange.
#[tokio::test]
async fn a_refused_client_certificate_fails_the_request() {
    let (ca, clients) = (Ca::new("servers"), Ca::new("clients"));
    let refused = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
    for (identity, reason) in [
        (None, rustls::Error::NoCertificatesPresented),
        (Some(ca.identity()), refused),
    ] {
        for (version, kind) in [
            (&rustls::version::TLS12, ErrorKind::Tls),
            (&rustls::version::TLS13, ErrorKind::Protocol),
        ] {
            for alpn in [&b"h2"[..], b"http/1.1"] {
                let tls = Tls {
                    clients: Some(&clients),
                    version,
                    alpn,
                };
                let server = server(&ca, tls).await;
                let mut builder = Client::builder().only_root_certificates(ca.root());
                if let Some(identity) = &identity {
                    builder = builder.identity(identity.clone());
                }
                assert_eq!(failure(builder, &server).await, kind, "{version:?}");
                // One attempt: another connection would be refused alike.
                assert_eq!(server.handshakes(), [Err(reason.clone())]);
            }
        }
    }
}

#[test]
fn a_certificate_is_read_from_der_and_from_a_pem_bundle() {
    let (one, two) = (Ca::new("one"), Ca::new("two"));
    Certificate::from_der(one.0.der()).expect("a certificate");
    let bundle = [one.0.pem(), one.0.key().serialize_pem(), two.0.pem()].concat();
    let roots = Certificate::from_pem(bundle.as_bytes()).expect("certificates");
    assert_eq!(roots.len(), 2);
}

#[test]
fn what_is_not_a_certificate_is_refused() {
    let key = KeyPair::generate().expect("a key").serialize_pem();
    let not_x509 = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let unended = "-----BEGIN CERTIFICATE-----\nAAAA\n";
    for pem in ["", &key, not_x509, unended] {
        let error = Certificate::from_pem(pem.as_bytes()).expect_err("no certificate");
        assert_eq!(error.kind(), ErrorKind::Tls, "{pem}");
    }
    let error = Certificate::from_der(b"not a certificate").expect_err("no certificate");
    assert_eq!(error.kind(), ErrorKind::Tls);
}

#[test]
fn an_identity_needs_a_certificate_and_its_own_key() {
    let _ = default_provider().install_default();
    let (certificate, key) = Ca::new("clients").issue(ExtendedKeyUsagePurpose::ClientAuth);
    let (certificate, key) = (certificate.pem(), key.serialize_pem());
    let other = KeyPair::generate().expect("a key").serialize_pem();
    let both = [certificate.as_str(), &key].concat();
    Identity::from_pem(both.as_bytes(), both.as_bytes()).expect("one file holds both");
    for (chain, key) in [
        ("", key.as_str()),
        (&certificate, ""),
        (&certificate, &other),
    ] {
        let error =
            Identity::from_pem(chain.as_bytes(), key.as_bytes()).expect_err("no usable identity");
        assert_eq!(error.kind(), ErrorKind::Tls);
    }
}
