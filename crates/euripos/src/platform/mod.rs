//! What the platform this build targets can do.
//!
//! Platform code lives in one module per platform behind `cfg(target_os)`;
//! the rest of the crate branches on the capabilities reported here.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
use std::task::Poll;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
#[cfg(any(test, target_os = "android"))]
use rustls::{
    CertificateError, DigitallySignedStruct, SignatureScheme,
    client::WebPkiServerVerifier,
    client::danger::{HandshakeSignatureValid, ServerCertVerified},
    pki_types::{ServerName, UnixTime},
};
use tokio::sync::watch;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod addresses;
#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(test, fuzzing, target_os = "windows"))]
#[cfg_attr(
    not(target_os = "windows"),
    allow(
        dead_code,
        reason = "only Windows has the lists; elsewhere they are tested"
    )
)]
mod proxy_list;
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
mod race;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tcp_info;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
use addresses::addresses;
#[cfg(target_os = "android")]
pub(crate) use android::{
    bind_to_network, network_source, platform_verifier, proxy_routes, query_https, server_verifier,
};
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) use apple::{
    Stream, connection_path, network_source, proxy_routes, query_https, round_trip_time,
};
#[cfg(target_os = "linux")]
pub(crate) use linux::{network_source, proxy_routes, query_https};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use tcp_info::round_trip_time;
#[cfg(target_os = "windows")]
use windows::addresses;
#[cfg(target_os = "windows")]
pub(crate) use windows::{network_source, proxy_routes, query_https};

/// What must hold for any datagram the monitor reads, where the platform has
/// netlink.
#[cfg(any(test, fuzzing))]
pub(crate) fn check_netlink(datagram: &[u8]) {
    #[cfg(target_os = "linux")]
    linux::check_netlink(datagram);
    let _ = datagram;
}
#[cfg(any(test, fuzzing))]
pub(crate) use proxy_list::check as check_proxy_list;

/// Query `name`'s HTTPS records through the platform's resolver
/// ([`crate::dns`]) on `network`, where the platform can put a query to a
/// given network, and on the network it is on otherwise. Where the platform
/// has no way to query them, there is no answer, and the origin's records are
/// `Unknown`.
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
#[allow(
    clippy::unused_async,
    reason = "the signature is every platform's; the others query asynchronously"
)]
pub(crate) async fn query_https(
    _network: Option<crate::NetworkId>,
    _name: &str,
) -> Option<crate::dns::Answer> {
    None
}

/// Whether this platform reports the network it is on through
/// [`network_source`].
pub(crate) const OBSERVES_NETWORK: bool = cfg!(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
    target_os = "android"
));

/// The most bytes to give a connection in one write, so that what the system
/// has accepted and not yet sent stays bounded.
///
/// A non-blocking Winsock send takes a buffer of any size whole once its send
/// buffer has room for some of it. On Apple platforms the stream sets its own
/// bound, just under 512 KiB (`SEND_WINDOW` in `apple/connection.rs`). On the
/// others a write takes only what fits.
pub(crate) const WRITE_LIMIT: usize = if cfg!(target_os = "windows") {
    64 << 10
} else {
    usize::MAX
};

/// The routes the platform's proxy configuration gives a request to `host`
/// on `port`, over TLS when `tls`, in the order to try them: through a
/// proxy, or `None` for the origin directly. Never empty. Read for each
/// request (docs/design/proxy.md, "Platform proxy").
///
/// Where the platform has no proxy configuration to read, every request
/// goes to its origin.
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
#[allow(
    clippy::unused_async,
    clippy::unnecessary_wraps,
    reason = "the signature is every platform's; Windows and Apple resolve off the runtime"
)]
pub(crate) async fn proxy_routes(
    _tls: bool,
    _host: &str,
    _port: u16,
) -> Result<Vec<Option<crate::proxy::Hop>>, crate::Error> {
    Ok(vec![None])
}

/// The platform's network source, opened on the monitor's runtime. `None`
/// where the platform reports nothing about the network, or the source could
/// not be opened.
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
    target_os = "android"
)))]
#[allow(
    clippy::unused_async,
    reason = "the signature is every platform's; Linux opens its source asynchronously"
)]
pub(crate) async fn network_source() -> Option<Unobservable> {
    None
}

/// The source of a platform that reports nothing about the network.
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
    target_os = "android"
)))]
pub(crate) enum Unobservable {}

#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
    target_os = "android"
)))]
impl crate::monitor::Source for Unobservable {
    fn observe(&mut self) -> crate::NetworkFacts {
        match *self {}
    }

    fn changed(&mut self) -> impl Future<Output = ()> {
        std::future::pending()
    }
}

/// The byte stream of a connection the platform opened: a socket, or on
/// macOS and iOS a Network.framework connection.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) type Stream = tokio::net::TcpStream;

/// The system's round-trip time of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RoundTrip {
    pub(crate) time: std::time::Duration,
    /// How many sent bytes the peer had acknowledged. Only an acknowledgement
    /// of sent bytes measures a round trip, so while this stays the same
    /// `time` is the same measurement. Always the same where the system does
    /// not report it. Network.framework reports no acknowledgement: there it
    /// counts the reports that show a new measurement instead.
    pub(crate) acked: u64,
}

/// The system's round-trip time to the peer of `stream`, where the platform
/// has one to read (docs/design/estimator.md).
///
/// It is pending while the system collects the time, which only Apple's does.
/// The stream then wakes the task that waits to read it, which asks again.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
pub(crate) fn round_trip_time(_stream: &mut Stream) -> Poll<Option<RoundTrip>> {
    Poll::Ready(None)
}

/// What the platform says of the path one connection was made on
/// (docs/design/network-context.md, "Connections whose own path changes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathState {
    /// Whether the connection can send and receive now.
    viable: bool,
    /// How many times it stopped being viable, or a better path than its own
    /// appeared.
    departures: u64,
}

impl Default for PathState {
    fn default() -> Self {
        Self {
            viable: true,
            departures: 0,
        }
    }
}

#[cfg_attr(
    not(any(test, target_os = "macos", target_os = "ios")),
    expect(dead_code, reason = "only Network.framework reports a path's changes")
)]
impl PathState {
    /// The connection can send and receive, or no longer can.
    pub(crate) fn set_viable(&mut self, viable: bool) {
        if self.viable && !viable {
            self.departures += 1;
        }
        self.viable = viable;
    }

    /// A new connection would take a better path than this one's.
    pub(crate) fn better_path(&mut self) {
        self.departures += 1;
    }
}

/// The path of one connection, followed as the platform reports on it.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionPath {
    now: watch::Receiver<PathState>,
    /// The departures the connection was put to use after.
    known: u64,
}

impl ConnectionPath {
    #[cfg_attr(
        not(any(test, target_os = "macos", target_os = "ios")),
        expect(dead_code, reason = "only Network.framework reports a path's changes")
    )]
    pub(crate) fn new(now: watch::Receiver<PathState>) -> Self {
        Self { now, known: 0 }.in_use()
    }

    /// The path of a connection put to use now. What was reported while it
    /// was being made does not count: a better path it did not take then, the
    /// next connection would not take either. But one that is not viable now
    /// is left, and stays so once it is viable again.
    pub(crate) fn in_use(mut self) -> Self {
        let now = *self.now.borrow();
        // One that is not viable departed at least once, to become so.
        self.known = now.departures - u64::from(!now.viable);
        self
    }

    /// Whether the connection can send and receive now.
    pub(crate) fn is_viable(&self) -> bool {
        self.now.borrow().viable
    }

    /// Whether later requests should use another connection: this one stopped
    /// being viable, if only for a while, or has a better path beside it.
    pub(crate) fn is_left(&self) -> bool {
        let now = self.now.borrow();
        !now.viable || now.departures != self.known
    }

    /// Resolves once [`is_left`](Self::is_left) holds.
    pub(crate) async fn left(mut self) {
        let known = self.known;
        self.reaches(|now| !now.viable || now.departures != known)
            .await;
    }

    /// Resolves once the connection is viable, or once it is not.
    pub(crate) async fn viable(mut self, viable: bool) {
        self.reaches(|now| now.viable == viable).await;
    }

    async fn reaches(&mut self, state: impl FnMut(&PathState) -> bool) {
        if self.now.wait_for(state).await.is_err() {
            // The connection is gone: nothing more will be said of it.
            std::future::pending::<()>().await;
        }
    }
}

/// The path of the connection `stream` is, where the platform reports on
/// each connection's. The others tell the pool only of the network
/// ([`network_source`]).
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) fn connection_path(_stream: &Stream) -> Option<ConnectionPath> {
    None
}

/// Blocks a current-thread runtime's thread, from inside it, until a close the
/// kernel has acknowledged has also reached the connection's task.
///
/// The runtime reads a socket itself once its thread is free, so there is
/// nothing to wait for. Network.framework reports the close on a thread of
/// its own some time after the kernel has it, and wakes the task from there:
/// the wake waits in the runtime's global queue while its thread is blocked.
#[cfg(test)]
pub(crate) fn block_until_close_is_delivered() {
    use std::time::{Duration, Instant};

    if !cfg!(any(target_os = "macos", target_os = "ios")) {
        return;
    }
    let runtime = tokio::runtime::Handle::current().metrics();
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime.global_queue_depth() == 0 {
        assert!(Instant::now() < deadline, "the close was not delivered");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What a client keeps to race its connection attempts
/// (docs/design/happy-eyeballs.md).
#[derive(Debug, Default)]
pub(crate) struct Racing {
    #[cfg_attr(
        any(target_os = "macos", target_os = "ios", not(feature = "https-records")),
        expect(dead_code, reason = "only a race that reads HTTPS records asks it")
    )]
    resolver: crate::dns::Resolver,
    /// Told when the attempts in progress are to start over.
    restarted: watch::Sender<()>,
}

impl Racing {
    /// Stops the attempts in progress. The requests that wait for them start
    /// over, from the name.
    pub(crate) fn restart(&self) {
        self.restarted.send_replace(());
    }
}

/// How one connection is raced.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    any(target_os = "macos", target_os = "ios"),
    expect(dead_code, reason = "Network.framework races on its own terms")
)]
pub(crate) struct Race<'a> {
    pub(crate) racing: &'a Racing,
    /// Whether the origin's HTTPS records say where to connect.
    pub(crate) records: bool,
}

/// Why the system holds back one connection attempt that it may still let go
/// on, if it does: it asks the user to allow it, or brings up what carries it.
/// Only Network.framework says so; elsewhere no attempt is held.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held(Arc<Mutex<Option<io::Error>>>);

impl Held {
    /// Records that the attempt is held for `reason`, or no longer.
    #[cfg_attr(
        not(any(test, target_os = "macos", target_os = "ios")),
        expect(dead_code, reason = "only Network.framework holds an attempt")
    )]
    pub(crate) fn set(&self, reason: Option<io::Error>) {
        *lock(&self.0) = reason;
    }

    /// Whether the attempt is held now.
    pub(crate) fn is_held(&self) -> bool {
        lock(&self.0).is_some()
    }
}

/// The attempts in progress to open one connection. One that is dropped, with
/// its [`Held`], is no longer among them.
#[derive(Debug, Default)]
pub(crate) struct Attempts(Mutex<Vec<Weak<Mutex<Option<io::Error>>>>>);

impl Attempts {
    /// A new attempt, which is not held.
    pub(crate) fn start(&self) -> Held {
        let held = Held::default();
        let mut attempts = lock(&self.0);
        attempts.retain(|attempt| attempt.strong_count() > 0);
        attempts.push(Arc::downgrade(&held.0));
        held
    }

    /// Why an attempt is held, taken from it, where one is.
    pub(crate) fn take_reason(&self) -> Option<io::Error> {
        let attempts = lock(&self.0);
        attempts
            .iter()
            .filter_map(Weak::upgrade)
            .find_map(|attempt| lock(&attempt).take())
    }

    /// Whether there are attempts, and every one is held.
    pub(crate) fn all_held(&self) -> bool {
        let attempts = lock(&self.0);
        let mut live = attempts.iter().filter_map(Weak::upgrade).peekable();
        live.peek().is_some() && live.all(|attempt| lock(&attempt).is_some())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Open a TCP connection to `host` (a name or an IP address) on `port`.
///
/// With sockets, the host is resolved by the system resolver and each
/// address it returns is tried in order until one accepts, each socket bound
/// first to the network the platform names ([`bind_to_network`]). With `race`
/// they are tried a delay apart instead, without waiting for one to fail. A
/// failure is [`ErrorKind::Connect`](crate::ErrorKind::Connect).
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) async fn connect(
    host: &str,
    port: u16,
    race: Option<Race<'_>>,
    _held: &Held,
) -> Result<Stream, crate::Error> {
    let Some(race) = race else {
        return connect_in_order(host, port).await;
    };
    let mut restarted = race.racing.restarted.subscribe();
    loop {
        tokio::select! {
            biased;
            // The attempts are dropped, which closes their sockets.
            Ok(()) = restarted.changed() => {}
            connected = race::connect(host, port, race) => return connected,
        }
    }
}

/// Open a TCP connection to `host` on `port` through Network.framework, which
/// resolves the name and races its addresses itself, with or without `race`.
/// `held` is told while the system holds the connection back.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) async fn connect(
    host: &str,
    port: u16,
    _race: Option<Race<'_>>,
    held: &Held,
) -> Result<Stream, crate::Error> {
    apple::connect(host, port, held).await
}

/// Connect to each address of `host` in turn.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
async fn connect_in_order(host: &str, port: u16) -> Result<Stream, crate::Error> {
    use crate::{Error, ErrorKind};

    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| Error::with_source(ErrorKind::Connect, error))?;
    let mut last = None;
    for address in addresses {
        match connect_to(address).await {
            Ok(tcp) => return Ok(tcp),
            Err(error) => last = Some(error),
        }
    }
    Err(match last {
        Some(error) => Error::with_source(ErrorKind::Connect, error),
        None => Error::with_source(ErrorKind::Connect, "the host resolved to no address"),
    })
}

/// The addresses of `name` in `family`, each with port 0. This platform is
/// none of the supported ones, so the resolver is asked for both families.
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
async fn addresses(
    name: Arc<str>,
    family: race::Family,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let found = tokio::net::lookup_host((&*name, 0)).await?;
    Ok(found
        .filter(|address| address.is_ipv6() == (family == race::Family::V6))
        .collect())
}

/// Connect a socket to `address`, bound to the platform's network first.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
async fn connect_to(address: std::net::SocketAddr) -> std::io::Result<Stream> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    bind_to_network(&socket)?;
    socket.connect(address).await
}

/// Bind `socket`, before it connects, to the network the platform reports
/// traffic leaves through. Only Android binds: elsewhere a socket takes the
/// route the kernel picks when it connects.
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is every platform's; Android's binding can fail"
)]
fn bind_to_network(_socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
    Ok(())
}

/// Whether rustls-platform-verifier can verify certificates in this process.
///
/// `Err` holds why it cannot, as an error message. A caller treats it as a
/// TLS failure rather than calling into the verifier.
#[cfg(not(target_os = "android"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is every platform's; Android reports an error"
)]
pub(crate) fn platform_verifier() -> Result<(), &'static str> {
    Ok(())
}

/// The platform's certificate verifier, trusting the `extra` roots as well as
/// the platform's. Called only where [`platform_verifier`] reports it can
/// verify.
#[cfg(not(target_os = "android"))]
pub(crate) fn server_verifier(
    extra: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, rustls::Error> {
    let verifier = if extra.is_empty() {
        rustls_platform_verifier::Verifier::new(provider)
    } else {
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider)
    }?;
    Ok(Arc::new(verifier))
}

/// Adds roots to a platform verifier that takes none, which is Android's: a
/// certificate the platform reports as `UnknownIssuer` is verified again
/// against the extra roots alone. Any other error of the platform stands.
///
/// On Android `UnknownIssuer` is every refusal of the platform's trust
/// manager, not only a missing issuer: a pin mismatch and a Certificate
/// Transparency failure arrive as the same error, so neither binds a chain an
/// extra root vouches for.
///
/// See docs/design/tls.md.
#[cfg(any(test, target_os = "android"))]
#[derive(Debug)]
struct ExtraRoots {
    platform: Arc<dyn ServerCertVerifier>,
    extra: Arc<WebPkiServerVerifier>,
}

#[cfg(any(test, target_os = "android"))]
impl ExtraRoots {
    fn new(
        platform: Arc<dyn ServerCertVerifier>,
        extra: Vec<CertificateDer<'static>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        for root in extra {
            roots.add(root)?;
        }
        let extra = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|error| rustls::Error::Other(rustls::OtherError(Arc::new(error))))?;
        Ok(Self { platform, extra })
    }
}

#[cfg(any(test, target_os = "android"))]
impl ServerCertVerifier for ExtraRoots {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let platform = self.platform.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        match platform {
            Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) => self
                .extra
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now),
            verdict => verdict,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.platform.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::ring::{default_provider, sign::any_supported_type};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig,
        SignatureScheme, SupportedProtocolVersion,
    };
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::ExtraRoots;

    /// A platform verifier that gives every certificate the same verdict.
    #[derive(Debug)]
    struct Verdict(Result<(), CertificateError>);

    impl ServerCertVerifier for Verdict {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.0
                .clone()
                .map(|()| ServerCertVerified::assertion())
                .map_err(Error::InvalidCertificate)
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            unreachable!("handshakes use a WebPKI verifier as the platform")
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            unreachable!("handshakes use a WebPKI verifier as the platform")
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// A self-signed certificate for `localhost`, whose subject is `subject`.
    fn certificate(subject: &str) -> CertificateDer<'static> {
        certificate_and_key(subject).0
    }

    fn certificate_and_key(subject: &str) -> (CertificateDer<'static>, rcgen::KeyPair) {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("a valid name");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, subject);
        let key = rcgen::KeyPair::generate().expect("a key");
        let certificate = params
            .self_signed(&key)
            .expect("a self-signed certificate")
            .der()
            .clone();
        (certificate, key)
    }

    /// A platform verifier that trusts one certificate no test presents, and
    /// checks handshake signatures as the real ones do.
    fn webpki_platform() -> Arc<WebPkiServerVerifier> {
        let mut roots = RootCertStore::empty();
        roots.add(certificate("other")).expect("a root");
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()))
            .build()
            .expect("a verifier")
    }

    /// What a client makes of a loopback handshake over `version` with a
    /// server that presents `certificate`, an added root the platform does not
    /// know, and signs with `key`.
    async fn handshake(
        version: &'static SupportedProtocolVersion,
        certificate: CertificateDer<'static>,
        key: &rcgen::KeyPair,
    ) -> Result<(), Error> {
        let provider = Arc::new(default_provider());
        let signer = any_supported_type(&PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .expect("a supported key");
        // Unlike `with_single_cert`, this takes a key of another certificate.
        let presented = CertifiedKey::new(vec![certificate.clone()], signer);
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .expect("ring supports the version")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(presented)));
        let verifier = ExtraRoots::new(webpki_platform(), vec![certificate], provider.clone())
            .expect("a verifier");
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .expect("ring supports the version")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("an address");
        let accept = async {
            let (tcp, _) = listener.accept().await.expect("a connection");
            // The client's side reports a refusal.
            let _ = TlsAcceptor::from(Arc::new(server)).accept(tcp).await;
        };
        let connect = async {
            let tcp = TcpStream::connect(address).await.expect("connect");
            let name = ServerName::try_from("localhost").expect("a name");
            TlsConnector::from(Arc::new(client))
                .connect(name, tcp)
                .await
                .map(|_| ())
        };
        let both = async { tokio::join!(accept, connect).1 };
        tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("the handshake ends")
            .map_err(|error| error.downcast::<Error>().expect("a TLS error"))
    }

    #[tokio::test]
    async fn an_extra_root_completes_a_handshake_only_with_its_own_key() {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let (root, key) = certificate_and_key("root");
            assert_eq!(handshake(version, root.clone(), &key).await, Ok(()));
            let (_, other) = certificate_and_key("root");
            assert_eq!(
                handshake(version, root, &other).await,
                Err(Error::InvalidCertificate(CertificateError::BadSignature)),
                "{version:?}"
            );
        }
    }

    /// What a client whose platform says `platform`, with `root` added, makes
    /// of `certificate` presented for `name`.
    fn verify(
        platform: Result<(), CertificateError>,
        root: CertificateDer<'static>,
        certificate: &CertificateDer<'_>,
        name: &'static str,
    ) -> Result<(), Error> {
        let provider = Arc::new(default_provider());
        ExtraRoots::new(Arc::new(Verdict(platform)), vec![root], provider)
            .expect("a verifier")
            .verify_server_cert(
                certificate,
                &[],
                &ServerName::try_from(name).expect("a name"),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    #[test]
    fn an_extra_root_is_asked_only_where_the_platform_knows_no_issuer() {
        let root = certificate("root");
        let unknown = || Err(CertificateError::UnknownIssuer);
        assert_eq!(verify(unknown(), root.clone(), &root, "localhost"), Ok(()));
        assert_eq!(
            verify(
                Err(CertificateError::Revoked),
                root.clone(),
                &root,
                "localhost"
            ),
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        );
        // The platform's own roots still count.
        assert_eq!(
            verify(Ok(()), certificate("other"), &root, "localhost"),
            Ok(())
        );
    }

    #[test]
    fn an_extra_root_vouches_only_for_its_own_certificates_and_names() {
        let root = certificate("root");
        let unknown = || Err(CertificateError::UnknownIssuer);
        assert_eq!(
            verify(unknown(), certificate("other"), &root, "localhost"),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        );
        assert!(matches!(
            verify(unknown(), root.clone(), &root, "example.com"),
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            ))
        ));
    }

    #[test]
    fn signature_schemes_are_the_platforms() {
        let platform = webpki_platform();
        let schemes = platform.supported_verify_schemes();
        let extra = ExtraRoots::new(
            platform,
            vec![certificate("other")],
            Arc::new(default_provider()),
        )
        .expect("a verifier");
        assert_eq!(extra.supported_verify_schemes(), schemes);
    }
}
