//! TLS: rustls with the platform verifier or the caller's roots, the client's
//! own certificate, and HTTP/2 and HTTP/1.1 offered by ALPN.
//!
//! See docs/baseline.md, "TLS and protocol negotiation", and
//! docs/design/tls.md.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::{Error, ErrorKind, platform};

/// The ALPN protocol IDs offered, most preferred first.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// An X.509 certificate a client trusts as a root.
///
/// Give it to
/// [`ClientBuilder::extra_root_certificates`](crate::ClientBuilder::extra_root_certificates)
/// or
/// [`ClientBuilder::only_root_certificates`](crate::ClientBuilder::only_root_certificates).
#[derive(Clone)]
pub struct Certificate(CertificateDer<'static>);

impl Certificate {
    /// The certificate `der` encodes.
    ///
    /// # Errors
    ///
    /// Fails as [`ErrorKind::Tls`](crate::ErrorKind::Tls) when `der` is not
    /// an X.509 certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::new(CertificateDer::from(der.to_vec()))
    }

    /// Every certificate in `pem`, in order: a file with one, or a bundle.
    ///
    /// PEM sections of another kind, such as a private key, are skipped.
    ///
    /// # Errors
    ///
    /// Fails as [`ErrorKind::Tls`](crate::ErrorKind::Tls) when `pem` holds no
    /// certificate, is not well-formed PEM, or holds a certificate that is
    /// not X.509.
    pub fn from_pem(pem: &[u8]) -> Result<Vec<Self>, Error> {
        chain_from_pem(pem)?.into_iter().map(Self::new).collect()
    }

    fn new(der: CertificateDer<'static>) -> Result<Self, Error> {
        // Whether it can be a root is settled here, not on the first request.
        RootCertStore::empty().add(der.clone()).map_err(tls)?;
        Ok(Self(der))
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate").finish_non_exhaustive()
    }
}

/// The certificate a client presents to a server that asks for one (mutual
/// TLS), and its private key.
///
/// Set it with [`ClientBuilder::identity`](crate::ClientBuilder::identity).
#[derive(Clone)]
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivateKeyDer<'static>>,
}

impl Identity {
    /// The identity of the PEM certificates in `chain` and the PEM private
    /// key in `key`.
    ///
    /// `chain` starts with the client's own certificate, followed by any
    /// intermediates the server needs. The first private key in `key` is
    /// used, unencrypted, as PKCS #8, PKCS #1 (RSA) or SEC1 (EC). Sections of
    /// another kind are skipped, so one file that holds both can be passed
    /// twice.
    ///
    /// # Errors
    ///
    /// Fails as [`ErrorKind::Tls`](crate::ErrorKind::Tls) when `chain` holds
    /// no certificate, `key` holds no such key, either is not well-formed
    /// PEM, or the key is unsupported or does not belong to the first
    /// certificate. In a build with no `crypto-*` feature, the key can be
    /// checked against the certificate only once the application has
    /// installed a rustls provider; without one here, a mismatch fails the
    /// first `https` request instead.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, Error> {
        let chain = chain_from_pem(chain)?;
        let key = PrivateKeyDer::from_pem_slice(key).map_err(tls)?;
        if let Ok(provider) = provider() {
            CertifiedKey::from_der(chain.clone(), key.clone_key(), &provider).map_err(tls)?;
        }
        Ok(Self {
            chain,
            key: Arc::new(key),
        })
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is never printed.
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

/// The certificates in `pem`, of which there is at least one.
fn chain_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, Error> {
    let chain: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(tls)?;
    if chain.is_empty() {
        return Err(tls("the pem holds no certificate"));
    }
    Ok(chain)
}

/// An [`ErrorKind::Tls`] error caused by `source`.
fn tls(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::with_source(ErrorKind::Tls, source)
}

/// The roots a client trusts.
#[derive(Debug)]
pub(crate) enum Roots {
    /// The platform's, and these.
    Platform(Vec<Certificate>),
    /// These alone.
    Only(Vec<Certificate>),
}

impl Default for Roots {
    fn default() -> Self {
        Self::Platform(Vec::new())
    }
}

/// What a client is told about TLS.
#[derive(Debug, Default)]
pub(crate) struct Settings {
    pub(crate) roots: Roots,
    pub(crate) identity: Option<Identity>,
}

/// Where a client's TLS configuration comes from.
#[derive(Clone)]
pub(crate) enum Trust {
    /// Built from the client's settings on first use, and kept once built.
    Settings(Arc<Lazy>),
    /// A fixed configuration; tests use it to trust their own certificate.
    #[cfg(test)]
    Fixed(Arc<ClientConfig>),
}

/// A client's TLS configuration, and how to build it.
pub(crate) struct Lazy {
    build: Box<dyn Fn() -> Result<ClientConfig, Error> + Send + Sync>,
    built: Mutex<Option<Arc<ClientConfig>>>,
}

impl Trust {
    pub(crate) fn new(settings: Settings) -> Self {
        Self::lazy(move || client_config(&settings))
    }

    /// What `build` returns, called on first use and again after a failure.
    fn lazy(build: impl Fn() -> Result<ClientConfig, Error> + Send + Sync + 'static) -> Self {
        Self::Settings(Arc::new(Lazy {
            build: Box::new(build),
            built: Mutex::default(),
        }))
    }

    /// The platform's roots and no identity.
    #[cfg(test)]
    pub(crate) fn platform() -> Self {
        Self::new(Settings::default())
    }

    /// The configuration to handshake with.
    ///
    /// Blocks while it is built, by this call or another: on Linux that reads
    /// the system's root certificates from disk. Never call it on a runtime's
    /// thread.
    fn config(&self) -> Result<Arc<ClientConfig>, Error> {
        match self {
            Self::Settings(lazy) => {
                let mut built = lazy.built.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(config) = &*built {
                    return Ok(config.clone());
                }
                // A failure is not kept: the application may install a
                // provider, or the platform's trust store may become readable,
                // before the next request.
                let config = Arc::new((lazy.build)()?);
                *built = Some(config.clone());
                Ok(config)
            }
            #[cfg(test)]
            Self::Fixed(config) => Ok(config.clone()),
        }
    }

    /// Runs the TLS handshake for `host` over `tcp`, off the runtime's
    /// threads: building the configuration may block one, and so may the
    /// platform's verifier, for as long as it fetches revocation data. Dropped
    /// meanwhile, this returns at once and the connection closes when the
    /// blocking call returns.
    ///
    /// See docs/baseline.md, "Certificate verification".
    pub(crate) async fn handshake<IO>(&self, host: &str, tcp: IO) -> Result<TlsStream<IO>, Error>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let name = ServerName::try_from(host.to_owned()).map_err(tls)?;
        let trust = self.clone();
        poll_blocking(Box::pin(async move {
            let connector = TlsConnector::from(trust.config()?);
            connector.connect(name, tcp).await.map_err(tls)
        }))
        .await?
    }
}

/// Runs `future`, whose polls may block, with each poll on tokio's blocking
/// pool. No thread is held between polls.
///
/// A panic in `future` resumes here. Fails as [`ErrorKind::Tls`] when the
/// runtime is shutting down.
async fn poll_blocking<F>(mut future: F) -> Result<F::Output, Error>
where
    F: Future<Output: Send> + Unpin + Send + 'static,
{
    /// Keeps a wake that comes before anyone waits for it.
    struct Woken(Notify);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let woken = Arc::new(Woken(Notify::new()));
    loop {
        let waker = Waker::from(woken.clone());
        let polled = tokio::task::spawn_blocking(move || {
            let poll = Pin::new(&mut future).poll(&mut Context::from_waker(&waker));
            (future, poll)
        });
        let (pending, poll) = polled.await.map_err(|error| match error.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(cancelled) => tls(cancelled),
        })?;
        if let Poll::Ready(output) = poll {
            return Ok(output);
        }
        future = pending;
        woken.0.notified().await;
    }
}

/// The crypto provider the client uses: ring, which `crypto-ring` selects,
/// whatever the process installed as its default.
///
/// See docs/adr/0001-crypto-provider.md, "Choice".
#[cfg(feature = "crypto-ring")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "a build without a provider feature can fail here"
)]
fn provider() -> Result<Arc<CryptoProvider>, Error> {
    Ok(Arc::new(rustls::crypto::ring::default_provider()))
}

/// The crypto provider the client uses: with no `crypto-*` feature, the
/// process-wide default the application installed, as
/// docs/adr/0001-crypto-provider.md specifies for a build without one.
#[cfg(not(feature = "crypto-ring"))]
fn provider() -> Result<Arc<CryptoProvider>, Error> {
    CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| tls("no rustls crypto provider is installed for this process"))
}

/// The configuration `settings` describe, offering [`ALPN`].
fn client_config(settings: &Settings) -> Result<ClientConfig, Error> {
    let builder = |provider| {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls)
    };
    let config = match &settings.roots {
        Roots::Platform(extra) => {
            let verifier = platform_verifier_where(platform::platform_verifier(), extra)?;
            builder(provider()?)?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        }
        // The platform is not asked, so this works where it is unavailable.
        Roots::Only(only) => {
            let mut roots = RootCertStore::empty();
            for Certificate(root) in only {
                roots.add(root.clone()).map_err(tls)?;
            }
            builder(provider()?)?.with_root_certificates(roots)
        }
    };
    let config = match &settings.identity {
        Some(identity) => config
            .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
            .map_err(tls)?,
        None => config.with_no_client_auth(),
    };
    Ok(with_alpn(config))
}

/// The platform's verifier, trusting `extra` as well, where `available` is
/// what the platform reports about it. One reported unavailable fails as
/// [`ErrorKind::Tls`] without being called, because on Android it would panic.
fn platform_verifier_where(
    available: Result<(), &'static str>,
    extra: &[Certificate],
) -> Result<Arc<dyn ServerCertVerifier>, Error> {
    available.map_err(tls)?;
    let extra = extra.iter().map(|root| root.0.clone()).collect();
    platform::server_verifier(extra, provider()?).map_err(tls)
}

/// `config` offering [`ALPN`].
pub(crate) fn with_alpn(mut config: ClientConfig) -> ClientConfig {
    config.alpn_protocols = ALPN.iter().map(|id| id.to_vec()).collect();
    config
}

/// Whether the handshake on `stream` agreed on HTTP/2.
pub(crate) fn negotiated_h2<IO>(stream: &TlsStream<IO>) -> bool {
    stream.get_ref().1.alpn_protocol() == Some(b"h2")
}

#[cfg(test)]
mod tests {
    use super::{
        ALPN, Certificate, Identity, Roots, Settings, Trust, client_config,
        platform_verifier_where, poll_blocking, with_alpn,
    };
    use crate::ErrorKind;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::task::Poll;
    use std::time::Duration;

    #[tokio::test]
    async fn polls_run_off_the_runtime_until_the_future_is_ready() {
        let runtime = std::thread::current().id();
        let mut polls = 0;
        let future = std::future::poll_fn(move |cx| {
            assert_ne!(std::thread::current().id(), runtime);
            polls += 1;
            if polls == 3 {
                return Poll::Ready(polls);
            }
            // Woken before anyone waits for it.
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let output = tokio::time::timeout(Duration::from_secs(10), poll_blocking(future))
            .await
            .expect("no wake is lost")
            .expect("the runtime is up");
        assert_eq!(output, 3);
    }

    #[tokio::test]
    #[should_panic(expected = "the verifier panicked")]
    async fn a_panic_off_the_runtime_resumes_in_the_caller() {
        let future = std::future::poll_fn(|_| -> Poll<()> { panic!("the verifier panicked") });
        let _ = poll_blocking(future).await;
    }

    /// A handshake over a transport whose other end is closed: it fails once
    /// there is a configuration to start it with.
    async fn handshake_with_nobody(trust: &Trust) -> crate::Error {
        let (tcp, _) = tokio::io::duplex(1024);
        trust
            .handshake("localhost", tcp)
            .await
            .expect_err("nobody answers")
    }

    #[tokio::test]
    async fn a_build_that_blocks_does_not_stall_the_runtime() {
        // A build without `crypto-ring` takes the process's provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (building, mut started) = tokio::sync::mpsc::unbounded_channel();
        let (release, released) = mpsc::channel();
        let released = Mutex::new(released);
        let builds = Arc::new(AtomicUsize::new(0));
        let counted = builds.clone();
        let trust = Trust::lazy(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            building.send(()).expect("the test is waiting");
            released
                .lock()
                .expect("one build at a time")
                .recv_timeout(Duration::from_secs(10))
                .expect("the test runs while the build blocks");
            client_config(&Settings {
                roots: Roots::Only(Vec::new()),
                identity: None,
            })
        });

        // A timeout, a timer of this runtime's one thread, ends the request
        // that builds the configuration and one that waits for that build.
        let short = Duration::from_millis(50);
        tokio::time::timeout(short, handshake_with_nobody(&trust))
            .await
            .expect_err("the build blocks");
        started.recv().await.expect("the build started");
        tokio::time::timeout(short, handshake_with_nobody(&trust))
            .await
            .expect_err("the build still blocks");

        // The build goes on without the request that started it, and is kept.
        release.send(()).expect("the build is blocked");
        let error = tokio::time::timeout(Duration::from_secs(10), handshake_with_nobody(&trust))
            .await
            .expect("the build ended");
        assert_eq!(error.kind(), ErrorKind::Tls);
        assert_eq!(builds.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_unavailable_platform_verifier_fails_as_tls() {
        // With a provider installed, only the verifier can fail the build.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let error = platform_verifier_where(Err("not initialised"), &[])
            .expect_err("an unavailable verifier is not built");
        assert_eq!(error.kind(), ErrorKind::Tls);
        let source = std::error::Error::source(&error).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some("not initialised"));
    }

    #[test]
    fn debug_shows_no_key_or_certificate() {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a self-signed certificate");
        let (chain, private) = (key.cert.pem(), key.signing_key.serialize_pem());
        let identity =
            Identity::from_pem(chain.as_bytes(), private.as_bytes()).expect("an identity");
        assert_eq!(format!("{identity:?}"), "Identity { .. }");
        let roots = Certificate::from_pem(chain.as_bytes()).expect("a certificate");
        assert_eq!(format!("{roots:?}"), "[Certificate { .. }]");
    }

    #[cfg(not(feature = "crypto-ring"))]
    #[test]
    fn without_a_provider_feature_the_installed_default_is_used() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let installed = rustls::crypto::CryptoProvider::get_default()
            .expect("a provider is installed for the process");
        let provider = super::provider().expect("the installed provider is found");
        assert!(Arc::ptr_eq(&provider, installed));
    }

    #[test]
    fn alpn_offers_h2_before_http1() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let config = with_alpn(config);
        assert_eq!(config.alpn_protocols, ALPN.map(<[u8]>::to_vec));
        assert_eq!(config.alpn_protocols[0], b"h2");
    }
}
