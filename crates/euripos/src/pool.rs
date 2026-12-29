//! The connection pool: hyper-util's composable `client::pool` layers over a
//! TCP and TLS connector. The platform opens the TCP connection
//! ([`platform::connect`]).
//!
//! One pool entry per origin ([`Dst`]), held in [`Origins`] while a request to
//! the origin is in flight or a connection to it is open. Each entry is a
//! `negotiate` service: it connects, and ALPN decides whether the connection
//! becomes an HTTP/2 connection shared by every request through [`Shared`], or
//! an HTTP/1.1 connection that serves one request at a time from a `cache`.
//! A connection idle for [`POOL_IDLE`] is closed. See docs/baseline.md,
//! "Connection pool" and "Idle connections".
//!
//! A connection belongs to the stay on a network it was made in ([`Stay`]):
//! once that ends it is not handed out again, an idle one is closed, and a
//! request in flight on one fails unless it keeps progressing. See
//! docs/design/network-context.md, "Connections across a network change".
//!
//! Where the platform also reports on one connection's own path
//! ([`ConnectionPath`]), a connection that stopped being viable, or has a
//! better path beside it, takes no later request, and a request in flight on
//! one that is not viable fails unless it keeps progressing. See
//! "Connections whose own path changes" there.
//!
//! Nor is one kept across a suspend or a resume of the client, and none is
//! kept idle between the two ([`Origins::set_suspended`]). See
//! docs/design/api.md, "Lifecycle".
//!
//! Nor once the platform stops blocking the process's traffic, as when Doze
//! ends ([`Resumes`]): the pool drops its entries, and a request that has no
//! connection yet starts over. See docs/design/android.md, "Resume after Doze".
//!
//! A request through a proxy (docs/design/proxy.md) is keyed by its origin
//! and the proxy: an `http` one is sent to the proxy in absolute form, and an
//! `https` one through a tunnel the connector opens with `CONNECT`.

use std::collections::{HashMap, VecDeque};
use std::error::Error as StdError;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::uri::{Authority, Scheme};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::upgrade::Upgraded;
use hyper_util::client::pool::{cache, negotiate};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{self, Handle};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use tower_layer::layer_fn;
use tower_service::Service;

use crate::estimator::{self, Estimator, Meter, Observed, Receiving};
use crate::monitor::{NetworkMonitor, Resumes, Stay};
use crate::platform::{Attempts, ConnectionPath, Held, Race, Racing};
use crate::proxy::{Hop, Setting};
use crate::timeout::{POOL_IDLE, Progress, Stall, Timeouts, deadline, until};
use crate::tls::{Trust, negotiated_h2};
use crate::{
    Body, CostClass, Error, ErrorKind, NetworkFacts, NetworkQuality, TimeoutKind, platform, proxy,
};

type BoxError = Box<dyn StdError + Send + Sync>;
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// How many times a request moves to another connection when the reused one it
/// was given turns out to be closed before anything was sent on it.
const STALE_RETRIES: usize = 3;

/// How many times a request is sent again after the server said it did not
/// process it, or hyper that a reused connection closed before it was sent.
const UNPROCESSED_RETRIES: usize = 3;

/// How long a request may go without progress once its connection's network is
/// gone, or while its connection is not viable. A lost packet of a connection that still works is sent again
/// after one second, and after two more (RFC 6298 §2).
const GRACE: Duration = Duration::from_secs(3);

/// How long after an attempt at one of a pinned host's addresses the next one
/// starts, where attempts are raced and that one has not failed first: the
/// delay `platform::race` leaves between the addresses it looks up.
const PINNED_DELAY: Duration = Duration::from_millis(250);

/// The addresses the caller gave for hosts, which are connected to in place of
/// those a lookup of the host would find. See docs/design/parity.md,
/// "Addresses for a host".
#[derive(Debug, Clone, Default)]
pub(crate) struct Pins(HashMap<String, Arc<[SocketAddr]>>);

impl Pins {
    /// Pins `host` to `addresses`, in place of those it had. Does nothing for
    /// an IP address, which is not looked up.
    pub(crate) fn insert(&mut self, host: &str, addresses: impl IntoIterator<Item = SocketAddr>) {
        let host = without_root(host);
        if host.parse::<IpAddr>().is_err() {
            self.0
                .insert(host.to_ascii_lowercase(), addresses.into_iter().collect());
        }
    }

    /// The addresses of `host`, a lowercase name.
    fn get(&self, host: &str) -> Option<Arc<[SocketAddr]>> {
        self.0.get(without_root(host)).cloned()
    }
}

/// `host` without the dot that ends a fully qualified name.
fn without_root(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

/// An origin, the proxy it is reached through, the stay on a network it is
/// reached in and whether another route is left: the pool key, and what the
/// connector connects to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Dst {
    tls: bool,
    /// The host as a name or an IP address, without IPv6 brackets.
    host: String,
    port: u16,
    /// The proxy, when the origin is reached through one.
    proxy: Option<Hop>,
    /// The addresses of the host to connect to, the proxy or else the origin,
    /// where the caller pinned it. Never looked up then, even when empty.
    pinned: Option<Arc<[SocketAddr]>>,
    /// The stay a connection to it belongs to. `None` where the platform does
    /// not report the network, or the connection does not leave the host.
    stay: Option<Stay>,
    /// Whether another route is left to try, for which an attempt the system
    /// holds back gives this one up.
    gives_way: bool,
}

impl Dst {
    /// The origin `uri` names.
    pub(crate) fn from_uri(uri: &Uri) -> Result<Self, Error> {
        let tls = match uri.scheme() {
            Some(scheme) if *scheme == Scheme::HTTPS => true,
            Some(scheme) if *scheme == Scheme::HTTP => false,
            Some(_) => return Err(invalid_uri("the request URI's scheme is not http or https")),
            None => return Err(invalid_uri("the request URI has no scheme")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| invalid_uri("the request URI has no host"))?;
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(invalid_uri("the request URI has no host"));
        }
        // `Uri` accepts brackets around the user information too, which
        // leaves half a pair in the host.
        if host.contains(['[', ']']) {
            return Err(invalid_uri("the request URI's host is not valid"));
        }
        Ok(Self {
            tls,
            host: host.to_ascii_lowercase(),
            port: proxy::port(authority)?.unwrap_or(if tls { 443 } else { 80 }),
            proxy: None,
            pinned: None,
            stay: None,
            gives_way: false,
        })
    }

    /// The origin reached by each route `setting` gives it during `stay`, at
    /// the addresses `pins` has for the first host of that route, in the order
    /// to try them. Never empty.
    pub(crate) async fn routes(
        self,
        setting: &Setting,
        pins: &Pins,
        stay: Option<Stay>,
    ) -> Result<Vec<Self>, Error> {
        let routes = setting.routes(self.tls, &self.host, self.port).await?;
        let count = routes.len();
        Ok(routes
            .into_iter()
            .enumerate()
            .map(|(index, proxy)| {
                let pinned = pins.get(proxy.as_ref().map_or(&self.host, |proxy| &proxy.host));
                let on_this_host = match &pinned {
                    Some(addresses) => addresses
                        .iter()
                        .all(|address| address.ip().to_canonical().is_loopback()),
                    None => is_loopback(&self.host),
                };
                Self {
                    // A proxy on this host still sends the request on over the
                    // network.
                    stay: stay.clone().filter(|_| proxy.is_some() || !on_this_host),
                    proxy,
                    pinned,
                    gives_way: index + 1 < count,
                    ..self.clone()
                }
            })
            .collect())
    }

    /// Whether the network a connection to it was made on is gone.
    fn is_left(&self) -> bool {
        self.stay.as_ref().is_some_and(Stay::is_over)
    }

    /// Whether requests to the origin are sent to a proxy whole, rather
    /// than to the origin or through a tunnel.
    fn forwarded(&self) -> bool {
        self.proxy.is_some() && !self.tls
    }

    /// Whether the origin's HTTPS records may say where to connect: it speaks
    /// TLS, and is reached directly and over the network. Where the caller
    /// pinned it, that is where to connect.
    fn reads_https_records(&self) -> bool {
        self.tls && self.proxy.is_none() && self.pinned.is_none() && !is_loopback(&self.host)
    }

    /// Opens a connection to the first host of the route: the proxy, or else
    /// the origin. `attempts` has each attempt in progress.
    async fn connect(
        &self,
        race: Option<Race<'_>>,
        attempts: &Attempts,
    ) -> Result<platform::Stream, Error> {
        let (host, port, default_port) = match &self.proxy {
            Some(proxy) => (&proxy.host, proxy.port, 80),
            None => (&self.host, self.port, if self.tls { 443 } else { 80 }),
        };
        let Some(pinned) = &self.pinned else {
            return platform::connect(host, port, race, &attempts.start()).await;
        };
        let delay = race.map(|_| PINNED_DELAY);
        connect_to_first(pinned, delay, attempts, |address, held| {
            let port = pinned_port(address, port, default_port);
            async move { platform::connect(&literal(address), port, race, &held).await }
        })
        .await
    }

    /// Whether `status` is a proxy's refusal of a request sent to it whole.
    ///
    /// Such a proxy answers for itself only when it refuses the request; no
    /// origin sends a `407` (RFC 9110 §15.5.8).
    fn refused(&self, status: StatusCode) -> bool {
        self.forwarded() && status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
    }
}

/// The port to connect to `address` on for a URL on `port`, which wins over the
/// address's own unless it is `default_port`, the one a URL need not name.
fn pinned_port(address: SocketAddr, port: u16, default_port: u16) -> u16 {
    if address.port() == 0 || port != default_port {
        port
    } else {
        address.port()
    }
}

/// The IP address of `address` as a host to connect to, with its IPv6 zone.
fn literal(address: SocketAddr) -> String {
    match address {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => format!("{}%{}", v6.ip(), v6.scope_id()),
        _ => address.ip().to_string(),
    }
}

/// The connection `attempt` makes to the first of `addresses` it can, trying
/// them in order: each once the one before has failed or, with a `delay`, has
/// taken that long, or once the system holds it back, which its [`Held`] says.
/// Attempts still in progress then go on, and are dropped once one is made.
async fn connect_to_first<T, F>(
    addresses: &[SocketAddr],
    delay: Option<Duration>,
    in_progress: &Attempts,
    attempt: impl Fn(SocketAddr, Held) -> F,
) -> Result<T, Error>
where
    F: Future<Output = Result<T, Error>>,
{
    let mut untried = addresses.iter();
    let mut attempts = Vec::new();
    let mut started = 0;
    let mut failure = None;
    loop {
        if let Some(&address) = untried.next() {
            started += 1;
            let held = in_progress.start();
            attempts.push((started, held.clone(), Box::pin(attempt(address, held))));
        } else if attempts.is_empty() {
            return Err(failure.unwrap_or_else(|| {
                Error::with_source(ErrorKind::Connect, "the host is pinned to no address")
            }));
        }
        let next_at = delay
            .filter(|_| untried.len() > 0)
            .map(|delay| Instant::now() + delay);
        loop {
            let finished = poll_fn(|cx| {
                for index in 0..attempts.len() {
                    let (number, held, attempt) = &mut attempts[index];
                    if let Poll::Ready(result) = attempt.as_mut().poll(cx) {
                        return Poll::Ready((attempts.remove(index).0, Some(result)));
                    }
                    // An earlier one leaves the latest its delay.
                    if untried.len() > 0 && *number == started && held.is_held() {
                        return Poll::Ready((started, None));
                    }
                }
                Poll::Pending
            });
            tokio::select! {
                biased;
                (number, result) = finished => match result {
                    None => break,
                    Some(Ok(connection)) => return Ok(connection),
                    Some(Err(error)) => {
                        failure = Some(error);
                        // An earlier one leaves the latest its delay.
                        if number == started || attempts.is_empty() {
                            break;
                        }
                    }
                },
                () = tokio::time::sleep_until(next_at.unwrap_or_else(Instant::now)),
                    if next_at.is_some() => break,
            }
        }
    }
}

/// The connection `connecting` makes. Where it `gives_way`, it fails once the
/// system holds back every one of its `attempts`, as if they had failed.
async fn unless_held<T>(
    attempts: &Attempts,
    gives_way: bool,
    connecting: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let mut connecting = pin!(connecting);
    poll_fn(|cx| {
        let connected = connecting.as_mut().poll(cx);
        if connected.is_pending()
            && gives_way
            && attempts.all_held()
            && let Some(reason) = attempts.take_reason()
        {
            return Poll::Ready(Err(Error::with_source(ErrorKind::Connect, reason)));
        }
        connected
    })
    .await
}

/// What `opening` gives by `deadline`, the end of the connect timeout. Where
/// one of its `attempts` is still held then, the error has the reason as its
/// source.
async fn open_by<T>(
    deadline: Instant,
    attempts: &Attempts,
    opening: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    // Outlives the timeout, and the attempts with it.
    let mut opening = pin!(opening);
    let opened = until(deadline, TimeoutKind::Connect, opening.as_mut()).await;
    opened.map_err(|error| match (error.kind(), attempts.take_reason()) {
        (kind @ ErrorKind::Timeout(_), Some(reason)) => Error::with_source(kind, reason),
        _ => error,
    })
}

/// Whether `host` names this host.
fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Resolves once `stay` is over; never, when there is none.
async fn left(stay: Option<Stay>) {
    match stay {
        Some(stay) => stay.over().await,
        None => std::future::pending().await,
    }
}

/// Resolves once another block than `resumes` counts has ended; never, when
/// there is no count.
async fn resumed(resumes: Option<Resumes>) {
    match resumes {
        Some(resumes) => resumes.next().await,
        None => std::future::pending().await,
    }
}

/// A request that names no origin cannot be connected anywhere.
fn invalid_uri(reason: &'static str) -> Error {
    Error::with_source(ErrorKind::Connect, reason)
}

/// The pool and the requests sent through it.
pub(crate) struct Pool {
    send: Box<SendFn>,
    network: Arc<StayFn>,
    set_suspended: Box<dyn Fn(bool) -> bool + Send + Sync>,
    /// The connector's, set where connection attempts are raced.
    racing: Option<Arc<Racing>>,
    estimator: Arc<Estimator>,
    /// How many origins the pool holds an entry for.
    #[cfg(test)]
    origins: Box<dyn Fn() -> usize + Send + Sync>,
}

/// Sends a request to an origin by the first of its routes that connects.
type SendFn = dyn Fn(Vec<Dst>, Request<Body>) -> BoxFuture<Result<Sent, Error>> + Send + Sync;

/// The stay on a network that is current when it is called.
type StayFn = dyn Fn() -> Option<Stay> + Send + Sync;

/// The blocks on this process's traffic that have ended when it is called.
type ResumesFn = dyn Fn() -> Option<Resumes> + Send + Sync;

/// The path of a connection the platform opened, where it reports on it.
type PathFn = dyn Fn(&platform::Stream) -> Option<ConnectionPath> + Send + Sync;

/// What came of a request given to the pool.
#[derive(Debug)]
pub(crate) enum Sent {
    /// The response head, and the connection it holds until its body ends.
    Answered(Response<Incoming>, Lease),
    /// The request, none of which was processed: the network its routes were
    /// chosen on is gone, and the next one may need others.
    Moved(Request<Body>),
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool").finish_non_exhaustive()
    }
}

impl Pool {
    /// The client's pool, which races its connection attempts with `racing`,
    /// and with `adaptive_http2` sets each HTTP/2 connection up for its path.
    pub(crate) fn new(
        timeouts: Timeouts,
        trust: Trust,
        racing: Option<Racing>,
        adaptive_http2: bool,
    ) -> Self {
        Self::watching(
            timeouts,
            trust,
            racing,
            adaptive_http2,
            Arc::new(NetworkMonitor::stay),
            Arc::new(NetworkMonitor::resumes),
            Arc::new(platform::connection_path),
        )
    }

    /// A pool on the network `network` reports.
    #[cfg(test)]
    pub(crate) fn on(timeouts: Timeouts, trust: Trust, network: Arc<StayFn>) -> Self {
        Self::watching(
            timeouts,
            trust,
            None,
            false,
            network,
            Arc::new(|| None),
            Arc::new(platform::connection_path),
        )
    }

    /// A pool on the network `network` reports, which drops its connections
    /// when `resumes` counts another block, and whose connections take the
    /// paths `path` reports.
    fn watching(
        timeouts: Timeouts,
        trust: Trust,
        racing: Option<Racing>,
        adaptive_http2: bool,
        network: Arc<StayFn>,
        resumes: Arc<ResumesFn>,
        path: Arc<PathFn>,
    ) -> Self {
        let connector = Connector::new(timeouts, trust, racing, adaptive_http2, path);
        let racing = connector.racing.clone();
        let path_left = connector.path_left.clone();
        let estimator = connector.estimator.clone();
        let make = move || {
            let service = negotiate::builder()
                .connect(connector.clone())
                .inspect(|connection: &Connection| connection.h2)
                .fallback(layer_fn(|connect| {
                    cache::builder().build(Http1 { connect })
                }))
                .upgrade(layer_fn(|connect| {
                    shared(Http2 { connect }, Http2Sender::is_open)
                }))
                .build();
            Origin::new(service, |service, now, keep_idle| {
                let mut http1_since = None;
                service.fallback_mut().retain(|http1: &mut Http1Sender| {
                    let since = http1.idle_since(now).filter(|_| keep_idle);
                    http1_since = earliest(http1_since, since);
                    since.is_some()
                });
                Unused {
                    http1_since,
                    http2: service.upgrade_mut().is_open(),
                }
            })
        };
        let origins = Origins::new(make, network.clone(), resumes, path_left);
        #[cfg(test)]
        let count = {
            let origins = origins.clone();
            Box::new(move || lock(&origins).entries.len())
        };
        let set_suspended = {
            let origins = origins.clone();
            Box::new(move |suspended| Origins::set_suspended(&origins, suspended))
        };
        let send = move |routes: Vec<Dst>, request: Request<Body>| -> BoxFuture<_> {
            let origins = origins.clone();
            Box::pin(async move {
                let mut routes = VecDeque::from(routes);
                let mut request = request;
                let mut resent = 0;
                loop {
                    let (dst, lease) = loop {
                        let Some(dst) = routes.pop_front() else {
                            return Err(Error::with_source(ErrorKind::Connect, "no route to try"));
                        };
                        let checkout = tokio::select! {
                            biased;
                            () = left(dst.stay.clone()) => return Ok(Sent::Moved(request)),
                            checkout = checkout(&origins, &dst, |connection| {
                                let http1 = connection.fallback_ref();
                                let http2 = connection.upgraded_ref();
                                http1.is_some_and(|http1| http1.inner().is_reused())
                                    || http2.is_some_and(|http2| http2.reused)
                            }) => checkout,
                        };
                        match checkout {
                            Ok((connection, reused, in_flight)) => {
                                let http1 =
                                    connection.fallback_ref().map(|http1| http1.inner().marks());
                                let http2 = connection.upgraded_ref().map(Http2Sender::marks);
                                let stay = dst.stay.clone();
                                let lease =
                                    Lease::new(connection, reused, in_flight, stay, http1, http2);
                                break (dst, lease);
                            }
                            // Nothing has been sent: the next route may connect.
                            Err(error) if !routes.is_empty() && fails_over(&error) => {}
                            Err(error) => return Err(error),
                        }
                    };
                    let again = resent < UNPROCESSED_RETRIES;
                    let (response, lease) =
                        match exchange(lease, request, timeouts.read_stall, again).await? {
                            Exchanged::Answered(response, lease) => (response, lease),
                            Exchanged::Unprocessed(unprocessed) => {
                                resent += 1;
                                request = unprocessed;
                                routes.push_front(dst);
                                continue;
                            }
                        };
                    // The lease is dropped unreleased, so the connection is
                    // closed.
                    if dst.refused(response.status()) {
                        return Err(Error::new(ErrorKind::ProxyAuthRequired));
                    }
                    return Ok(Sent::Answered(response, lease));
                }
            })
        };
        Self {
            send: Box::new(send),
            network,
            set_suspended,
            racing,
            estimator,
            #[cfg(test)]
            origins: count,
        }
    }

    /// The stay on a network the client is in now, for the routes of a
    /// request sent now.
    pub(crate) fn stay(&self) -> Option<Stay> {
        (self.network)()
    }

    /// What the pool's connections measured of each network.
    pub(crate) fn estimator(&self) -> &Estimator {
        &self.estimator
    }

    /// Suspends the pool, or resumes it. See [`Origins::set_suspended`].
    pub(crate) fn set_suspended(&self, suspended: bool) {
        // An attempt from before the process was frozen may never end, however
        // soon a new one would.
        if (self.set_suspended)(suspended)
            && let Some(racing) = &self.racing
        {
            racing.restart();
        }
    }

    /// Sends `request` by the first of `routes` that connects, trying them
    /// in order.
    pub(crate) fn send(
        &self,
        routes: Vec<Dst>,
        request: Request<Body>,
    ) -> BoxFuture<Result<Sent, Error>> {
        (self.send)(routes, request)
    }
}

/// The origins the pool holds an entry for, and the tasks that close their
/// idle connections. `S` is one origin's connections.
struct Origins<S> {
    entries: HashMap<Dst, Origin<S>>,
    make: Box<dyn Fn() -> Origin<S> + Send>,
    network: Arc<StayFn>,
    resumes: Arc<ResumesFn>,
    /// How many ended blocks the entries were made after.
    resumed: u64,
    /// Told when a connection's own path is left, which may leave an idle one
    /// to close.
    path_left: Arc<Notify>,
    /// Runs [`reap`] while a connection is idle, on each runtime that left one
    /// idle: a runtime may stop, or be kept without being driven, while
    /// another goes on. One may have been lost with its runtime.
    reapers: HashMap<runtime::Id, JoinHandle<()>>,
    /// Whether the client is suspended: no connection is kept idle.
    suspended: bool,
    /// How many times every entry was dropped, for a suspend or a resume. An
    /// entry, and the requests counted in it, belong to one of these.
    turn: u64,
}

impl<S: Clone + Send + 'static> Origins<S> {
    fn new(
        make: impl Fn() -> Origin<S> + Send + 'static,
        network: Arc<StayFn>,
        resumes: Arc<ResumesFn>,
        path_left: Arc<Notify>,
    ) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            entries: HashMap::new(),
            make: Box::new(make),
            network,
            resumes,
            resumed: 0,
            path_left,
            reapers: HashMap::new(),
            suspended: false,
            turn: 0,
        }))
    }

    /// Suspends the origins, or resumes them, and returns whether it did;
    /// nothing if they already are.
    ///
    /// Either way every entry goes, and the reapers with their timers. An
    /// idle connection closes now, and one a request is using, with no entry
    /// to go back to, when that request ends: the process may have been frozen
    /// since the connection was made, and a dead one can look alive. No later
    /// request finds either.
    fn set_suspended(this: &Mutex<Self>, suspended: bool) -> bool {
        let mut origins = lock(this);
        if origins.suspended == suspended {
            return false;
        }
        origins.suspended = suspended;
        for (_, reaper) in origins.reapers.drain() {
            reaper.abort();
        }
        let left = origins.take_entries();
        drop(origins);
        // Closes connections, which wakes their tasks: not under the lock.
        drop(left);
        true
    }

    /// Takes every entry out, and starts a new turn. A connection a request is
    /// using has no entry to go back to, and closes when that request ends. To
    /// drop outside the lock: it closes connections, which wakes their tasks.
    fn take_entries(&mut self) -> Vec<Origin<S>> {
        self.turn += 1;
        self.entries.drain().map(|(_, origin)| origin).collect()
    }

    /// [`take_entries`](Self::take_entries), if a block on the process's
    /// traffic has ended since this was last asked. Whoever takes the lock to
    /// look at the entries asks first, so that none finds a connection from
    /// before the block, whether or not a reaper has run.
    ///
    /// The reapers stay: the same resume wakes them.
    fn take_blocked(&mut self) -> Vec<Origin<S>> {
        let resumed = (self.resumes)().map_or(0, |resumes| resumes.count());
        if resumed == self.resumed {
            return Vec::new();
        }
        self.resumed = resumed;
        self.take_entries()
    }

    /// Counts a request to `dst` in, making its entry if there is none, and
    /// returns what counts it out and the connections it may use. Those that
    /// closed or have been idle too long are dropped first, so one whose
    /// timer is late is not handed out.
    fn enter(this: &Arc<Mutex<Self>>, dst: &Dst) -> (InFlight<S>, S) {
        // Dropped after the lock.
        let _blocked;
        let mut origins = lock(this);
        _blocked = origins.take_blocked();
        origins.prune(dst, Instant::now());
        let Self { entries, make, .. } = &mut *origins;
        let origin = entries.entry(dst.clone()).or_insert_with(make);
        origin.in_flight += 1;
        let service = origin.service.clone();
        let in_flight = InFlight {
            origins: Arc::downgrade(this),
            dst: dst.clone(),
            turn: origins.turn,
            runtime: Handle::current(),
        };
        (in_flight, service)
    }

    /// Counts a request to `dst` that entered in `turn` out, and has its idle
    /// connections closed in time by a task on `runtime`.
    fn leave(this: &Arc<Mutex<Self>>, dst: &Dst, turn: u64, runtime: &Handle) {
        let now = Instant::now();
        // Dropped after the lock.
        let _blocked;
        let mut origins = lock(this);
        _blocked = origins.take_blocked();
        if origins.turn != turn {
            // Its entry is gone; one there now counts other requests.
            return;
        }
        if let Some(origin) = origins.entries.get_mut(dst) {
            origin.in_flight -= 1;
            origin.unused_since = now;
        }
        if origins.prune(dst, now).is_none() {
            return;
        }
        // A reaper already on this runtime wakes no later than this
        // connection's time: every connection has the same timeout.
        let id = runtime.id();
        let path_left = origins.path_left.clone();
        let reapers = &mut origins.reapers;
        if reapers.get(&id).is_none_or(JoinHandle::is_finished) {
            reapers.retain(|_, reaper| !reaper.is_finished());
            let reaper = reap(Arc::downgrade(this), path_left, id);
            reapers.insert(id, runtime.spawn(reaper));
        }
    }

    /// Drops the connections to `dst` that no request may use any more, and
    /// its entry when that leaves it unused. Returns since when the longest
    /// idle of the others has been.
    ///
    /// An entry whose network is gone goes even while a request to it is in
    /// flight: no later one looks for it, and that request's connection, with
    /// no entry to go back to, closes when it ends.
    fn prune(&mut self, dst: &Dst, now: Instant) -> Option<Instant> {
        if dst.is_left() {
            self.entries.remove(dst);
            return None;
        }
        let keep_idle = !self.suspended;
        let origin = self.entries.get_mut(dst)?;
        let since = origin.prune(now, keep_idle);
        if since.is_none() && origin.in_flight == 0 {
            self.entries.remove(dst);
        }
        since
    }

    /// [`prune`](Self::prune) for every origin.
    fn prune_all(&mut self, now: Instant) -> Option<Instant> {
        let mut oldest = None;
        let keep_idle = !self.suspended;
        self.entries.retain(|dst, origin| {
            if dst.is_left() {
                return false;
            }
            let since = origin.prune(now, keep_idle);
            oldest = earliest(oldest, since);
            since.is_some() || origin.in_flight > 0
        });
        oldest
    }
}

/// Closes the idle connections of `origins` as their time comes, or when
/// their network is gone, their own path is left or a block on the process's
/// traffic has ended, and ends when none is idle. It runs on the runtime `id`.
///
/// It wakes for the longest idle connection and such a change only, so a
/// client with no idle connection has no timer, and one that stops sending
/// wakes only while connections it left open remain.
async fn reap<S: Clone + Send + 'static>(
    origins: Weak<Mutex<Origins<S>>>,
    path_left: Arc<Notify>,
    id: runtime::Id,
) {
    loop {
        // Told of every path left from here on, before the first poll too.
        let path_left = path_left.notified();
        let (stay, resumes, next) = {
            let Some(origins) = origins.upgrade() else {
                return;
            };
            // Dropped after the lock.
            let _blocked;
            let mut origins = lock(&origins);
            // Taken before the connections are looked at: a change after this
            // ends the wait below, and one before it is seen here.
            let stay = (origins.network)();
            let resumes = (origins.resumes)();
            _blocked = origins.take_blocked();
            let Some(since) = origins.prune_all(Instant::now()) else {
                // Under the lock, so the next idle connection starts another.
                origins.reapers.remove(&id);
                return;
            };
            (stay, resumes, since + POOL_IDLE)
        };
        tokio::select! {
            () = tokio::time::sleep_until(next) => {}
            () = left(stay) => {}
            () = resumed(resumes) => {}
            () = path_left => {}
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    [a, b].into_iter().flatten().min()
}

/// Whether a connection idle since `since` has been for too long.
fn expired(since: Instant, now: Instant) -> bool {
    now.saturating_duration_since(since) >= POOL_IDLE
}

/// One origin's connections, and the requests that may be using them.
struct Origin<S> {
    service: S,
    /// Drops the connections in `service` that no request may use any more,
    /// every idle HTTP/1.1 one unless told to keep them, and says what is
    /// left.
    unused: fn(&mut S, Instant, bool) -> Unused,
    in_flight: usize,
    /// When the last request ended; what it says is used only while none is
    /// in flight.
    unused_since: Instant,
}

/// The open connections of an origin that no request has checked out.
struct Unused {
    /// Since when the longest idle HTTP/1.1 connection has been.
    http1_since: Option<Instant>,
    /// Whether the shared HTTP/2 connection is open. Requests in flight may
    /// be using it.
    http2: bool,
}

impl<S> Origin<S> {
    fn new(service: S, unused: fn(&mut S, Instant, bool) -> Unused) -> Self {
        Self {
            service,
            unused,
            in_flight: 0,
            unused_since: Instant::now(),
        }
    }

    /// Drops the connections no request may use any more, and returns since
    /// when the longest idle of the others has been. An HTTP/2 connection is
    /// idle when no request to the origin is in flight; one idle too long
    /// counts as none, and is dropped with the origin's entry. So does any
    /// idle one without `keep_idle`.
    fn prune(&mut self, now: Instant, keep_idle: bool) -> Option<Instant> {
        let unused = (self.unused)(&mut self.service, now, keep_idle);
        let http2_idle = unused.http2 && self.in_flight == 0 && keep_idle;
        let http2_since =
            (http2_idle && !expired(self.unused_since, now)).then_some(self.unused_since);
        earliest(unused.http1_since, http2_since)
    }
}

/// Counts one request to an origin until dropped, which must be after every
/// connection it checked out went back.
struct InFlight<S: Clone + Send + 'static> {
    /// Weak, so a response still being read does not keep a dropped client's
    /// other connections open.
    origins: Weak<Mutex<Origins<S>>>,
    dst: Dst,
    /// The [`Origins::turn`] the request was counted in.
    turn: u64,
    /// The runtime the request was sent on: a body may be dropped outside it.
    runtime: Handle,
}

impl<S: Clone + Send + 'static> Drop for InFlight<S> {
    fn drop(&mut self) {
        if let Some(origins) = self.origins.upgrade() {
            Origins::leave(&origins, &self.dst, self.turn, &self.runtime);
        }
    }
}

/// Checks a connection to `dst` out of `origins`, making one if none is idle,
/// and counts the request it is for in. Also returns whether the connection
/// is one `reused` holds for, rather than made for this request.
///
/// It starts over when a block on the process's traffic ends: what it waits
/// for may be dead, or wait out a retransmission. Nothing has been sent.
async fn checkout<S, C>(
    origins: &Arc<Mutex<Origins<S>>>,
    dst: &Dst,
    reused: impl Fn(&C) -> bool,
) -> Result<(C, bool, InFlight<S>), Error>
where
    S: Service<Dst, Response = C, Error = BoxError> + Clone + Send + 'static,
    C: Service<Request<Body>, Error = BoxError>,
{
    loop {
        let resumes = (lock(origins).resumes)();
        tokio::select! {
            biased;
            () = resumed(resumes) => {}
            checkout = try_checkout(origins, dst, &reused) => return checkout,
        }
    }
}

/// [`checkout`], through whatever blocks end meanwhile.
async fn try_checkout<S, C>(
    origins: &Arc<Mutex<Origins<S>>>,
    dst: &Dst,
    reused: impl Fn(&C) -> bool,
) -> Result<(C, bool, InFlight<S>), Error>
where
    S: Service<Dst, Response = C, Error = BoxError> + Clone + Send + 'static,
    C: Service<Request<Body>, Error = BoxError>,
{
    let mut attempt = 0;
    loop {
        // `in_flight` is dropped after `origin`, which may hold a connection
        // to give back.
        let (in_flight, mut origin) = Origins::enter(origins, dst);
        poll_fn(|cx| origin.poll_ready(cx))
            .await
            .map_err(into_error)?;
        let mut connection = origin.call(dst.clone()).await.map_err(into_error)?;
        let reused = reused(&connection);
        match poll_fn(|cx| connection.poll_ready(cx)).await {
            Ok(()) => return Ok((connection, reused, in_flight)),
            // It went stale, and nothing has been sent on it: another
            // connection may serve the request. The server closed one that was
            // made for the request on purpose, and would close the next.
            Err(_) if reused && attempt < STALE_RETRIES => attempt += 1,
            Err(error) => return Err(into_error(error)),
        }
    }
}

/// Whether a route that failed to connect with `error` gives way to the
/// next one, as a browser moves down a PAC script's list: the proxy or the
/// origin could not be reached, the tunnel broke, or the connection did not
/// complete within the connect timeout, or the system holds it back
/// ([`unless_held`]). A TLS failure, or a proxy refusing
/// the credentials, would fail the same way on the next route, and is
/// reported. So is a proxy's answer refusing the tunnel ([`Refused`]): it is
/// the proxy's decision, as its refusal of a forwarded `http` request is,
/// and the next route, `DIRECT` included, would go around it.
fn fails_over(error: &Error) -> bool {
    if !matches!(
        error.kind(),
        ErrorKind::Connect | ErrorKind::Timeout(TimeoutKind::Connect)
    ) {
        return false;
    }
    let mut cause = error.source();
    while let Some(current) = cause {
        if current.is::<Refused>() {
            return false;
        }
        cause = current.source();
    }
    true
}

/// A proxy's answer refusing a `CONNECT`, other than a `407`: the cause of
/// the [`ErrorKind::Connect`] the tunnel fails with.
#[derive(Debug)]
struct Refused(StatusCode);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the proxy refused the tunnel with {}", self.0)
    }
}

impl StdError for Refused {}

/// The error `error`, a pool layer's boxed error, stands for.
fn into_error(error: BoxError) -> Error {
    let error = match error.downcast::<Error>() {
        Ok(error) => return *error,
        Err(error) => error,
    };
    let mut cause: Option<&(dyn StdError + 'static)> = Some(&*error);
    let mut kind = ErrorKind::Protocol;
    while let Some(current) = cause {
        if let Some(ours) = current.downcast_ref::<Error>() {
            kind = ours.kind();
            break;
        }
        cause = current.source();
    }
    Error::with_source(kind, error)
}

/// What came of sending a request on a connection.
enum Exchanged {
    /// The response head, and the connection its body arrives on.
    Answered(Response<Incoming>, Lease),
    /// The request, which the server did not process: it can be sent again.
    Unprocessed(Request<Body>),
}

/// Sends `request` on `lease` and waits for the response head, for as long as
/// the lease's [`Wait`] allows. A request the server did not process comes back
/// when `again` holds, with the lease dropped, so a closed connection is not
/// checked out again. One that was not sent comes back only from a reused
/// connection: a server that closes a new one at once, as it does over TLS 1.3
/// when it refuses the client's certificate, would close the next one too.
///
/// The lease marks an HTTP/1.1 connection unusable if this future is dropped
/// before the response arrives. docs/baseline.md ("Default timeouts")
/// specifies the stall.
async fn exchange(
    mut lease: Lease,
    request: Request<Body>,
    read_stall: Duration,
    again: bool,
) -> Result<Exchanged, Error> {
    // Only HTTP/2 lets the server refuse a request it was sent, so only
    // there is a copy kept to send again.
    let copy = if again && lease.is_http2() {
        try_clone(&request)
    } else {
        None
    };
    let reused = lease.reused;
    let mut wait = lease.wait(read_stall);
    let mut call = lease.call(request);
    let sent = poll_fn(|cx| match call.as_mut().poll(cx) {
        Poll::Ready(sent) => Poll::Ready(Ok(sent)),
        Poll::Pending => wait.poll_failed(cx).map(Err),
    })
    .await?;
    let error = match sent {
        Ok(response) => {
            lease.receiving = lease.watched.meter.as_ref().map(Meter::receive);
            return Ok(Exchanged::Answered(response, lease));
        }
        Err(error) => error,
    };
    let (error, unsent) = unsent(error);
    let unsent = unsent.filter(|_| reused);
    match unsent.or_else(|| copy.filter(|_| refused(&*error))) {
        Some(request) if again => Ok(Exchanged::Unprocessed(request)),
        _ => Err(wait.explain(into_error(error))),
    }
}

/// A request hyper gave back because its connection closed before any of it
/// was written, and why. It can be sent again whatever its method is.
struct Unsent {
    error: hyper::Error,
    request: Request<Body>,
}

impl fmt::Debug for Unsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Unsent").field(&self.error).finish()
    }
}

impl fmt::Display for Unsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection closed before the request was sent")
    }
}

impl StdError for Unsent {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.error)
    }
}

/// The error of a failed send, and the request when none of it was sent.
fn unsent(error: BoxError) -> (BoxError, Option<Request<Body>>) {
    match error.downcast::<Unsent>() {
        Ok(unsent) => (unsent.error.into(), Some(unsent.request)),
        Err(error) => (error, None),
    }
}

/// The error `error`, a failed send, is boxed as: with the request, prepared
/// for another connection by `restore`, where hyper gave it back.
fn send_error<B>(
    mut error: hyper::client::conn::TrySendError<Request<B>>,
    restore: impl FnOnce(Request<B>) -> Request<Body>,
) -> BoxError {
    match error.take_message() {
        Some(request) => Box::new(Unsent {
            error: error.into_error(),
            request: restore(request),
        }),
        None => error.into_error().into(),
    }
}

/// Whether the server said it did not process an HTTP/2 request: it reset
/// the stream with `REFUSED_STREAM`, or it is closing the connection without
/// an error and the stream came after the last one it will answer (RFC 9113
/// §8.7).
fn refused(error: &(dyn StdError + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(current) = cause {
        if let Some(h2) = current.downcast_ref::<h2::Error>() {
            return h2.is_remote()
                && ((h2.is_reset() && h2.reason() == Some(h2::Reason::REFUSED_STREAM))
                    || (h2.is_go_away() && h2.reason() == Some(h2::Reason::NO_ERROR)));
        }
        cause = current.source();
    }
    false
}

/// A copy of `request`, when its body can be sent again.
fn try_clone(request: &Request<Body>) -> Option<Request<Body>> {
    let mut copy = Request::new(request.body().try_clone()?);
    *copy.method_mut() = request.method().clone();
    *copy.uri_mut() = request.uri().clone();
    *copy.version_mut() = request.version();
    *copy.headers_mut() = request.headers().clone();
    *copy.extensions_mut() = request.extensions().clone();
    Some(copy)
}

/// A connection checked out of the pool for one exchange.
///
/// It goes back to the pool when dropped. An HTTP/1.1 connection dropped
/// before its exchange ended, response body and request body both, is marked
/// unusable, so it is closed rather than handed to the next request
/// mid-exchange.
pub(crate) struct Lease {
    /// Held from the response's head to its end. Dropped before `connection`,
    /// which the next request may have at once.
    receiving: Option<Receiving>,
    connection: Box<dyn Exchange>,
    /// Whether the connection was made for an earlier request.
    reused: bool,
    abandoned: Option<Arc<AtomicBool>>,
    upload: Option<Arc<Upload>>,
    progress: Arc<Progress>,
    /// The mark of an HTTP/2 connection that stalled.
    stalled: Option<Arc<AtomicBool>>,
    stay: Option<Stay>,
    watched: Watched,
    clean: bool,
}

/// What a [`Lease`] keeps of the connection it is for: its mark, the record of
/// its request's progress, and what is known of it.
type Marks<T> = ((Arc<AtomicBool>, Arc<T>), Watched);

/// What is known of a connection beside the requests on it.
#[derive(Clone, Default)]
struct Watched {
    /// What measures it, when there is a network to measure.
    meter: Option<Arc<Meter>>,
    /// Its path, where the platform reports on it.
    path: Option<ConnectionPath>,
    /// The address of the origin's server, where it is known: a proxy's is not
    /// one.
    remote: Option<SocketAddr>,
}

impl Watched {
    /// Whether later requests should use another connection.
    fn is_left(&self) -> bool {
        self.path.as_ref().is_some_and(ConnectionPath::is_left)
    }
}

impl Lease {
    /// `stay` is the one `connection` belongs to, `http1` the marks of an
    /// HTTP/1.1 connection, and `http2` those of an HTTP/2 one.
    fn new<C, S>(
        connection: C,
        reused: bool,
        in_flight: InFlight<S>,
        stay: Option<Stay>,
        http1: Option<Marks<Upload>>,
        http2: Option<Marks<Progress>>,
    ) -> Self
    where
        CheckedOut<C, S>: Exchange + 'static,
        S: Clone + Send + 'static,
    {
        let (http1, http1_watched) = http1.unzip();
        let (http2, http2_watched) = http2.unzip();
        let (abandoned, upload) = http1.unzip();
        let (stalled, http2) = http2.unzip();
        let progress = upload
            .as_ref()
            .map(|upload| upload.progress.clone())
            .or(http2)
            .unwrap_or_default();
        Self {
            connection: Box::new(CheckedOut {
                connection,
                _in_flight: in_flight,
            }),
            reused,
            abandoned,
            upload,
            progress,
            stalled,
            stay,
            watched: http1_watched.or(http2_watched).unwrap_or_default(),
            receiving: None,
            clean: false,
        }
    }

    /// A clock for the waits of the exchange on this lease, each of which may
    /// go `read_stall` without progress.
    pub(crate) fn wait(&self, read_stall: Duration) -> Wait {
        Wait::new(
            read_stall,
            self.progress.clone(),
            self.stalled.clone(),
            self.stay.clone(),
            self.watched.path.clone(),
        )
    }

    fn call(&mut self, request: Request<Body>) -> BoxFuture<Result<Response<Incoming>, BoxError>> {
        self.connection.call(request)
    }

    /// The address of the server that answers on the connection, where it is
    /// known.
    pub(crate) fn remote_addr(&self) -> Option<SocketAddr> {
        self.watched.remote
    }

    /// Whether the connection speaks HTTP/2; only HTTP/1.1 ones carry the
    /// abandoned mark.
    fn is_http2(&self) -> bool {
        self.abandoned.is_none()
    }

    /// The response ended: the connection may serve the next request, unless
    /// the response overtook the request's body. hyper still sends that body
    /// then, and the next request would wait for it.
    pub(crate) fn release(mut self) {
        self.clean = self.upload.as_ref().is_none_or(|upload| upload.is_sent());
    }
}

/// Bounds how long an exchange waits for the server without progress: for the
/// read-stall timeout, and for [`GRACE`] once the connection's network is gone
/// or while the connection is not viable. The first runs on beside the
/// second, so a path that comes and goes does not restart it.
pub(crate) struct Wait {
    stall: Stall,
    /// The clock of [`GRACE`], while the connection is [`lost`].
    grace: Option<Stall>,
    progress: Arc<Progress>,
    stalled: Option<Arc<AtomicBool>>,
    stay: Option<Stay>,
    path: Option<ConnectionPath>,
    /// Resolves when the connection may have turned [`lost`], or no longer be.
    turn: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
}

/// Whether a connection's network is gone, or the connection is not viable.
fn lost(stay: Option<&Stay>, path: Option<&ConnectionPath>) -> bool {
    stay.is_some_and(Stay::is_over) || path.is_some_and(|path| !path.is_viable())
}

/// Resolves when a connection that is [`lost`], or is not, may have turned. A
/// connection whose network is gone stays lost.
async fn turns(stay: Option<Stay>, path: Option<ConnectionPath>, lost: bool) {
    let path = async {
        match path {
            Some(path) => path.viable(lost).await,
            None => std::future::pending().await,
        }
    };
    if !lost {
        tokio::select! {
            () = left(stay) => {}
            () = path => {}
        }
    } else if stay.as_ref().is_some_and(Stay::is_over) {
        std::future::pending::<()>().await;
    } else {
        path.await;
    }
}

impl Wait {
    fn new(
        read_stall: Duration,
        progress: Arc<Progress>,
        stalled: Option<Arc<AtomicBool>>,
        stay: Option<Stay>,
        path: Option<ConnectionPath>,
    ) -> Self {
        Self {
            stall: Stall::new(read_stall, progress.clone()),
            grace: None,
            progress,
            stalled,
            turn: Box::pin(turns(stay.clone(), path.clone(), false)),
            stay,
            path,
        }
    }

    /// What was waited for arrived: the clock stops until the next wait.
    pub(crate) fn stop(&mut self) {
        self.stall.stop();
        if let Some(grace) = &mut self.grace {
            grace.stop();
        }
    }

    /// Ready, with the error the exchange fails with, once the wait, which
    /// this call starts if none is running, has gone too long without
    /// progress. No later request uses the connection.
    pub(crate) fn poll_failed(&mut self, cx: &mut Context<'_>) -> Poll<Error> {
        while self.turn.as_mut().poll(cx).is_ready() {
            let lost = lost(self.stay.as_ref(), self.path.as_ref());
            if lost != self.grace.is_some() {
                self.grace = lost.then(|| Stall::new(GRACE, self.progress.clone()));
            }
            self.turn = Box::pin(turns(self.stay.clone(), self.path.clone(), lost));
        }
        let grace = self.grace.as_mut();
        let out_of_grace = grace.is_some_and(|grace| grace.poll_stalled(cx).is_ready());
        if !out_of_grace {
            ready!(self.stall.poll_stalled(cx));
        }
        if let Some(stalled) = &self.stalled {
            stalled.store(true, Ordering::Release);
        }
        Poll::Ready(Error::new(if self.grace.is_some() {
            ErrorKind::NetworkChanged
        } else {
            ErrorKind::Timeout(TimeoutKind::ReadStall)
        }))
    }

    /// `error`, which ended the exchange: a connection that broke once its
    /// network was gone, or while it was not viable, failed because of that.
    pub(crate) fn explain(&self, error: Error) -> Error {
        let lost = lost(self.stay.as_ref(), self.path.as_ref());
        if lost && error.kind() == ErrorKind::Protocol && broke(&error) {
            Error::with_source(ErrorKind::NetworkChanged, error)
        } else {
            error
        }
    }
}

/// Whether `error` says that the connection broke, rather than that the
/// server sent something wrong on it.
pub(crate) fn broke(error: &Error) -> bool {
    // hyper and rustls report malformed data as an I/O error of these kinds.
    let lost = |error: &io::Error| {
        !matches!(
            error.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
        )
    };
    let mut cause = error.source();
    while let Some(current) = cause {
        if current.downcast_ref().is_some_and(lost)
            || current.downcast_ref::<hyper::Error>().is_some_and(|error| {
                // The last is a PING that was not answered.
                error.is_incomplete_message() || error.is_closed() || error.is_timeout()
            })
            || current
                .downcast_ref::<h2::Error>()
                .and_then(h2::Error::get_io)
                .is_some_and(lost)
        {
            return true;
        }
        cause = current.source();
    }
    false
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.clean
            && let Some(abandoned) = &self.abandoned
        {
            abandoned.store(true, Ordering::Release);
        }
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("http1", &self.abandoned.is_some())
            .finish_non_exhaustive()
    }
}

/// A negotiated connection, with its pool types erased.
trait Exchange: Send + Sync {
    fn call(&mut self, request: Request<Body>) -> BoxFuture<Result<Response<Incoming>, BoxError>>;
}

/// A connection, and the request it is checked out for: dropped in that
/// order.
struct CheckedOut<C, S: Clone + Send + 'static> {
    connection: C,
    _in_flight: InFlight<S>,
}

impl<C, S> Exchange for CheckedOut<C, S>
where
    C: Service<Request<Body>, Response = Response<Incoming>, Error = BoxError> + Send + Sync,
    C::Future: Send + 'static,
    S: Clone + Send + 'static,
{
    fn call(&mut self, request: Request<Body>) -> BoxFuture<Result<Response<Incoming>, BoxError>> {
        Box::pin(self.connection.call(request))
    }
}

/// Opens connections: TCP, a `CONNECT` tunnel for `https` through a proxy,
/// then TLS for `https`. The connect timeout covers the TCP connection and
/// the tunnel, and the TLS timeout the handshake.
#[derive(Clone)]
struct Connector {
    timeouts: Timeouts,
    trust: Trust,
    /// Set where connection attempts are raced.
    racing: Option<Arc<Racing>>,
    /// Whether an HTTP/2 connection is set up for its path.
    adaptive_http2: bool,
    estimator: Arc<Estimator>,
    path: Arc<PathFn>,
    /// Told by each connection it opened that its own path is left.
    path_left: Arc<Notify>,
}

impl Connector {
    fn new(
        timeouts: Timeouts,
        trust: Trust,
        racing: Option<Racing>,
        adaptive_http2: bool,
        path: Arc<PathFn>,
    ) -> Self {
        Self {
            timeouts,
            trust,
            racing: racing.map(Arc::new),
            adaptive_http2,
            estimator: Arc::default(),
            path,
            path_left: Arc::default(),
        }
    }
}

impl Service<Dst> for Connector {
    type Response = Connection;
    type Error = Error;
    type Future = BoxFuture<Result<Connection, Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Dst) -> Self::Future {
        let Self {
            timeouts,
            trust,
            racing,
            adaptive_http2,
            estimator,
            path,
            path_left,
        } = self.clone();
        let stay = dst.stay.clone();
        let meter = stay.map(|stay| Meter::new(estimator.clone(), stay));
        Box::pin(async move {
            let race = racing.as_deref().map(|racing| Race {
                racing,
                records: dst.reads_https_records(),
            });
            let attempts = Attempts::default();
            let opening = Box::pin(async {
                let connecting = dst.connect(race, &attempts);
                let tcp = unless_held(&attempts, dst.gives_way, connecting).await?;
                let path = path(&tcp);
                let remote = match dst.proxy {
                    Some(_) => None,
                    None => tcp.peer_addr().ok(),
                };
                let tcp = Observed::new(tcp, meter.clone(), platform::round_trip_time);
                let raw = match &dst.proxy {
                    Some(proxy) if dst.tls => Raw::Tunnel(tunnel(tcp, &dst, proxy).await?),
                    _ => Raw::Tcp(tcp),
                };
                Ok((raw, path, remote))
            });
            let (tcp, path, remote) =
                open_by(deadline(timeouts.connect), &attempts, opening).await?;
            let watched = || Watched {
                meter,
                path: path.map(ConnectionPath::in_use),
                remote,
            };
            let (io, h2) = match tcp {
                Raw::Tcp(tcp) if !dst.tls => {
                    let form = match &dst.proxy {
                        Some(proxy) => Form::Absolute(proxy.auth.clone()),
                        None => Form::Origin,
                    };
                    estimator::protocol_chosen(false, false);
                    return Ok(Connection {
                        watched: watched(),
                        path_left,
                        io: Io::Tcp(tcp),
                        form,
                        h2: false,
                        sizing: Sizing::default(),
                    });
                }
                Raw::Tcp(tcp) => {
                    let tls = until(
                        deadline(timeouts.tls),
                        TimeoutKind::Tls,
                        trust.handshake(&dst.host, tcp),
                    )
                    .await?;
                    let h2 = negotiated_h2(&tls);
                    (Io::Tls(Box::new(tls)), h2)
                }
                Raw::Tunnel(tunnel) => {
                    let tls = until(
                        deadline(timeouts.tls),
                        TimeoutKind::Tls,
                        trust.handshake(&dst.host, tunnel),
                    )
                    .await?;
                    let h2 = negotiated_h2(&tls);
                    (Io::Tunnel(Box::new(tls)), h2)
                }
            };
            estimator::protocol_chosen(true, h2);
            let sizing = match &dst.stay {
                Some(stay) if h2 && adaptive_http2 => {
                    Sizing::on(estimator::current_facts(), &estimator, stay)
                }
                _ => Sizing::default(),
            };
            Ok(Connection {
                watched: watched(),
                path_left,
                io,
                form: Form::Origin,
                h2,
                sizing,
            })
        })
    }
}

/// Opens a tunnel to `dst` through `proxy` over `tcp`, a connection to the
/// proxy: a `CONNECT` for the origin's authority (RFC 9110 §9.3.6) with the
/// proxy's credentials, whose `2xx` answer turns the connection into a byte
/// stream to the origin.
///
/// A `407` fails as [`ErrorKind::ProxyAuthRequired`]; any other refusal, or
/// a broken exchange, as [`ErrorKind::Connect`]. Only a broken exchange
/// gives way to the next route ([`fails_over`]).
async fn tunnel(tcp: Stream, dst: &Dst, proxy: &Hop) -> Result<Tunnel, Error> {
    fn connect(error: impl Into<BoxError>) -> Error {
        Error::with_source(ErrorKind::Connect, error)
    }
    let authority = Hop::authority(&dst.host, dst.port);
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = authority.parse().map_err(connect)?;
    let headers = request.headers_mut();
    headers.insert(
        header::HOST,
        HeaderValue::from_str(&authority).map_err(connect)?,
    );
    if let Some(auth) = &proxy.auth {
        headers.insert(header::PROXY_AUTHORIZATION, auth.clone());
    }
    let (mut sender, driver) = http1::handshake(TokioIo::new(tcp)).await.map_err(connect)?;
    tokio::spawn(async move {
        // The upgrade hands the connection back; an error reaches the
        // `CONNECT` it failed.
        let _ = driver.with_upgrades().await;
    });
    let response = sender.send_request(request).await.map_err(connect)?;
    match response.status() {
        status if status.is_success() => hyper::upgrade::on(response)
            .await
            .map(TokioIo::new)
            .map_err(connect),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(Error::new(ErrorKind::ProxyAuthRequired)),
        status => Err(connect(Refused(status))),
    }
}

/// A connection the platform opened, measured as it is read.
type Stream = Observed<platform::Stream>;

/// A tunnel through a proxy to an origin.
type Tunnel = TokioIo<Upgraded>;

/// A connection before TLS: to the origin or to a proxy, or a tunnel
/// through a proxy.
enum Raw {
    Tcp(Stream),
    Tunnel(Tunnel),
}

/// An open connection, the form HTTP/1.1 requests take on it, and whether
/// ALPN chose HTTP/2 on it.
struct Connection {
    watched: Watched,
    /// The connector's, told when this connection's path is left.
    path_left: Arc<Notify>,
    io: Io,
    form: Form,
    h2: bool,
    /// How to set up HTTP/2 on it.
    sizing: Sizing,
}

/// The stream window hyper gives an HTTP/2 connection. [`Sizing`] only ever
/// gives a larger one.
const STREAM_WINDOW: u32 = 2 << 20;

/// The largest stream window: the most a peer may send that nobody has read,
/// and the limit of hyper's own adaptive window.
const MAX_STREAM_WINDOW: u32 = 16 << 20;

/// How much larger the connection's window is than one stream's, as in
/// hyper's defaults, so that a response nobody reads leaves room for others.
const CONNECTION_MARGIN: u32 = 3 << 20;

/// How long an HTTP/2 connection with a request in flight has received
/// nothing when it is asked whether it is alive. hyper counts the time it was
/// idle before the request, so one idle for longer is asked at once. This and
/// the two below are not measured (#277). Together they stay under the
/// read-stall timeout's default, which would find a dead connection anyway.
const PING_AFTER: Duration = Duration::from_secs(10);

/// The least time the answer may take, and the most.
const PONG_BASE: Duration = Duration::from_secs(5);
const PONG_MAX: Duration = Duration::from_secs(15);

/// How an HTTP/2 connection is set up for the path it is on. What is `None`
/// is left as hyper has it. It holds for as long as the connection does:
/// hyper cannot change it later (docs/adr/0004-http2-flow-control.md).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sizing {
    /// How much one stream may receive before it is read.
    stream_window: Option<u32>,
    /// Asks a quiet connection whether it is alive, and closes it when no
    /// answer comes for this long.
    pong_timeout: Option<Duration>,
}

impl Sizing {
    /// The sizing for a connection made during `stay`, from what `estimator`
    /// knows about the network `facts`, the current ones, are of.
    fn on(facts: Option<NetworkFacts>, estimator: &Estimator, stay: &Stay) -> Self {
        // The facts were read before this, as in `Estimator::record`: they
        // are of the stay's network only if it is not over now.
        let Some(facts) = facts.filter(|_| !stay.is_over()) else {
            return Self::default();
        };
        facts.network().map_or_else(Self::default, |network| {
            Self::of(&estimator.quality(network), facts.cost_class())
        })
    }

    fn of(quality: &NetworkQuality, cost: CostClass) -> Self {
        let stream_window = quality
            .rtt()
            .zip(quality.throughput())
            .map(|(rtt, rate)| {
                // Twice what is under way at the measured rate: a window that
                // was the limit measures as the rate, and so can grow.
                let window = u128::from(rate).saturating_mul(rtt.as_nanos() * 2) / 1_000_000_000;
                u32::try_from(window)
                    .map_or(MAX_STREAM_WINDOW, |window| window.min(MAX_STREAM_WINDOW))
            })
            .filter(|window| *window > STREAM_WINDOW);
        // The scope allows no periodic wakeup where traffic may cost
        // something, and an unknown cost is not none.
        let pong_timeout = quality
            .rtt()
            .filter(|_| cost == CostClass::Unmetered)
            .map(|rtt| {
                PONG_BASE
                    .saturating_add(rtt.saturating_mul(10))
                    .min(PONG_MAX)
            });
        Self {
            stream_window,
            pong_timeout,
        }
    }

    /// hyper's HTTP/2 set up like this.
    fn builder(self) -> http2::Builder<TokioExecutor> {
        let mut builder = http2::Builder::new(TokioExecutor::new());
        if let Some(window) = self.stream_window {
            builder
                .initial_stream_window_size(window)
                .initial_connection_window_size(window + CONNECTION_MARGIN);
        }
        if let Some(timeout) = self.pong_timeout {
            builder
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_AFTER)
                .keep_alive_timeout(timeout);
        }
        builder
    }
}

/// The form of an HTTP/1.1 request's target (RFC 9112 §3.2).
#[derive(Clone)]
enum Form {
    /// The path and query, to the origin or through a tunnel.
    Origin,
    /// The absolute URI, to a proxy, with the `Proxy-Authorization` each
    /// request carries.
    Absolute(Option<HeaderValue>),
}

/// The byte stream under a connection.
enum Io {
    Tcp(Stream),
    Tls(Box<TlsStream<Stream>>),
    Tunnel(Box<TlsStream<Tunnel>>),
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tunnel(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tunnel(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            Self::Tls(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            Self::Tunnel(io) => Pin::new(io).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(io) => io.is_write_vectored(),
            Self::Tls(io) => io.is_write_vectored(),
            Self::Tunnel(io) => io.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_flush(cx),
            Self::Tls(io) => Pin::new(io).poll_flush(cx),
            Self::Tunnel(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tls(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tunnel(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

/// How far the current request's body has got on an HTTP/1.1 connection.
///
/// hyper drops a body once it has taken all of it, with the end perhaps
/// still in its write buffer, and flushes the connection only once that
/// buffer is empty: a flush after the drop is the end of the upload.
#[derive(Debug, Default)]
struct Upload {
    state: AtomicU8,
    /// When bytes were last written to the connection, which carries one
    /// request at a time.
    progress: Arc<Progress>,
}

impl Upload {
    /// Everything was written to the connection.
    const SENT: u8 = 0;
    /// hyper has taken the whole body.
    const TAKEN: u8 = 1;
    /// hyper is still reading the body.
    const SENDING: u8 = 2;

    /// `body`, its progress recorded here. A request with no body has
    /// nothing to upload.
    fn track(self: &Arc<Self>, body: Body) -> Uploading {
        let upload = if http_body::Body::is_end_stream(&body) {
            self.state.store(Self::SENT, Ordering::Release);
            None
        } else {
            self.state.store(Self::SENDING, Ordering::Release);
            Some(Taken(self.clone()))
        };
        Uploading {
            body,
            _upload: upload,
        }
    }

    /// The connection answered a write with `written`.
    fn wrote(&self, written: &Poll<io::Result<usize>>) {
        if matches!(written, Poll::Ready(Ok(count)) if *count > 0) {
            self.progress.record();
        }
    }

    /// The connection was flushed. Whether that ended the upload.
    fn flushed(&self) -> bool {
        // Only the end of a body taken whole: a flush between two of its
        // pieces is not the end of it.
        self.state
            .compare_exchange(Self::TAKEN, Self::SENT, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    fn is_sent(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::SENT
    }
}

/// Marks its upload taken when hyper drops the body that holds it.
struct Taken(Arc<Upload>);

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.state.store(Upload::TAKEN, Ordering::Release);
    }
}

/// A request body whose progress an [`Upload`] records.
struct Uploading {
    body: Body,
    _upload: Option<Taken>,
}

impl http_body::Body for Uploading {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A request body sent over HTTP/2, whose pieces record when they are
/// written.
///
/// The connection is shared and hyper takes a body well before it is sent,
/// so neither the connection's writes nor the body's frames say how far this
/// one has got.
struct Metered {
    body: Body,
    progress: Arc<Progress>,
}

impl http_body::Body for Metered {
    type Data = MeteredBytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<MeteredBytes>, Error>>> {
        let this = self.get_mut();
        Pin::new(&mut this.body).poll_frame(cx).map_ok(|frame| {
            frame.map_data(|bytes| MeteredBytes {
                bytes,
                progress: this.progress.clone(),
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A piece of a request body. h2 advances it as the connection takes its
/// bytes, which flow control lets it do only as the server reads them.
struct MeteredBytes {
    bytes: Bytes,
    progress: Arc<Progress>,
}

impl Buf for MeteredBytes {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
        if count > 0 {
            self.progress.record();
        }
    }
}

/// An HTTP/1.1 connection's byte stream, whose writes and flushes `upload`
/// records.
///
/// Each write is at most `write_limit` bytes ([`platform::WRITE_LIMIT`]), so
/// that a flush does not follow a large body the system took whole and has
/// yet to send.
struct Http1Io {
    io: Io,
    write_limit: usize,
    upload: Arc<Upload>,
}

impl AsyncRead for Http1Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Http1Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let buf = &buf[..buf.len().min(this.write_limit)];
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        this.upload.wrote(&written);
        written
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut room = self.write_limit;
        let fitting = bufs
            .iter()
            .take_while(|buf| {
                let left = room.checked_sub(buf.len());
                room = left.unwrap_or(room);
                left.is_some()
            })
            .count();
        match bufs.get(fitting) {
            // Nothing before it to write: a part of it is the whole write.
            Some(over) if room == self.write_limit => self.poll_write(cx, over),
            _ => {
                let this = self.get_mut();
                let written = Pin::new(&mut this.io).poll_write_vectored(cx, &bufs[..fitting]);
                this.upload.wrote(&written);
                written
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.io).poll_flush(cx);
        if let Poll::Ready(Ok(())) = flushed
            && this.upload.flushed()
        {
            // hyper 1.12 looks for its next request, or for the pool having
            // dropped the connection, only before this flush. When the
            // response ended before the upload it does not look again, and a
            // dropped connection stays open: poll it once more.
            cx.waker().wake_by_ref();
        }
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// Runs a connection's `driver` to its end, on a task of its own, and tells
/// `path_left` once later requests should leave `path`, the connection's.
fn drive<D>(driver: D, path: Option<ConnectionPath>, path_left: Arc<Notify>)
where
    D: Future<Output: Send> + Send + 'static,
{
    tokio::spawn(async move {
        let mut driver = std::pin::pin!(driver);
        // The connection's error reaches the requests it failed.
        if let Some(path) = path {
            tokio::select! {
                biased;
                _ = &mut driver => return,
                () = path.left() => path_left.notify_waiters(),
            }
        }
        let _ = driver.await;
    });
}

/// Makes an HTTP/1.1 connection over each connection `connect` opens.
#[derive(Clone)]
struct Http1<C> {
    connect: C,
}

impl<C> Service<Dst> for Http1<C>
where
    C: Service<Dst, Response = Connection, Error = BoxError>,
    C::Future: Send + 'static,
{
    type Response = Http1Sender;
    type Error = BoxError;
    type Future = BoxFuture<Result<Http1Sender, BoxError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.connect.poll_ready(cx)
    }

    fn call(&mut self, dst: Dst) -> Self::Future {
        let connecting = self.connect.call(dst);
        Box::pin(async move {
            let connection = connecting.await?;
            let upload = Arc::<Upload>::default();
            let io = Http1Io {
                io: connection.io,
                write_limit: platform::WRITE_LIMIT,
                upload: upload.clone(),
            };
            let (sender, driver) = http1::handshake(TokioIo::new(io)).await?;
            drive(
                driver,
                connection.watched.path.clone(),
                connection.path_left,
            );
            Ok(Http1Sender {
                sender,
                form: connection.form,
                watched: connection.watched,
                abandoned: Arc::default(),
                upload,
                used: false,
                idle_since: None,
            })
        })
    }
}

/// Makes the one HTTP/2 connection [`Shared`] shares, over the
/// connection the negotiation handed it.
#[derive(Clone)]
struct Http2<C> {
    connect: C,
}

impl<C> Service<()> for Http2<C>
where
    C: Service<(), Response = Connection, Error = BoxError>,
    C::Future: Send + 'static,
{
    type Response = Http2Sender;
    type Error = BoxError;
    type Future = BoxFuture<Result<Http2Sender, BoxError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.connect.poll_ready(cx)
    }

    fn call(&mut self, (): ()) -> Self::Future {
        let connecting = self.connect.call(());
        Box::pin(async move {
            let connection = connecting.await?;
            let (sender, driver) = connection
                .sizing
                .builder()
                .handshake(TokioIo::new(connection.io))
                .await?;
            drive(
                driver,
                connection.watched.path.clone(),
                connection.path_left,
            );
            Ok(Http2Sender {
                sender,
                watched: connection.watched,
                reused: false,
                progress: Arc::default(),
                stalled: Arc::default(),
            })
        })
    }
}

/// One HTTP/2 connection per origin, made by `make` and shared by every
/// request to it while `open` holds for it.
fn shared<M>(make: M, open: fn(&M::Response) -> bool) -> Shared<M>
where
    M: Service<()>,
{
    Shared {
        make,
        open,
        made: Arc::new(AsyncMutex::new(None)),
    }
}

/// Shares the one connection `make` makes between every request.
///
/// A request that finds no connection, or one `open` no longer holds for,
/// makes one while holding the lock, so requests arriving meanwhile wait for
/// it and share it. A request dropped mid-make only releases the lock, and the
/// next one tries again. It replaces hyper-util's `singleton`, whose dropped
/// participants can cancel a later attempt and panic (#37).
struct Shared<M: Service<()>> {
    make: M,
    open: fn(&M::Response) -> bool,
    made: Arc<AsyncMutex<Option<M::Response>>>,
}

impl<M: Service<()> + Clone> Clone for Shared<M> {
    fn clone(&self) -> Self {
        Self {
            make: self.make.clone(),
            open: self.open,
            made: self.made.clone(),
        }
    }
}

impl<M: Service<()>> Shared<M> {
    /// Whether the shared connection was made and is open. A lock that is
    /// held is a request's, which is making one.
    fn is_open(&self) -> bool {
        self.made
            .try_lock()
            .is_ok_and(|made| made.as_ref().is_some_and(self.open))
    }
}

impl<M> Service<()> for Shared<M>
where
    M: Service<()> + Clone + Send + 'static,
    M::Response: Clone + Send,
    M::Error: Into<BoxError>,
    M::Future: Send,
{
    type Response = M::Response;
    type Error = BoxError;
    type Future = BoxFuture<Result<M::Response, BoxError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        // `call` checks whether a connection is needed before making one.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, (): ()) -> Self::Future {
        let mut maker = self.make.clone();
        let open = self.open;
        let slot = self.made.clone();
        Box::pin(async move {
            let mut made = slot.lock().await;
            // Checked under the lock, so a connection that closed is replaced
            // however busy the lock is.
            match &*made {
                Some(service) if open(service) => return Ok(service.clone()),
                Some(_) => *made = None,
                None => {}
            }
            poll_fn(|cx| maker.poll_ready(cx))
                .await
                .map_err(Into::into)?;
            let service = maker.call(()).await.map_err(Into::into)?;
            *made = Some(service.clone());
            Ok(service)
        })
    }
}

/// Sends requests over one HTTP/1.1 connection, one at a time.
struct Http1Sender {
    sender: http1::SendRequest<Uploading>,
    watched: Watched,
    form: Form,
    /// Set when a request was abandoned mid-exchange, after which the
    /// connection is never reused.
    abandoned: Arc<AtomicBool>,
    upload: Arc<Upload>,
    /// Whether a request was sent on the connection.
    used: bool,
    /// When the connection was first seen in the cache since its last
    /// request.
    idle_since: Option<Instant>,
}

impl Http1Sender {
    /// What a [`Lease`] of this connection marks it by.
    fn marks(&self) -> Marks<Upload> {
        let marks = (self.abandoned.clone(), self.upload.clone());
        (marks, self.watched.clone())
    }

    /// Whether the connection was not made for the request that has it: an
    /// earlier one used it, or left it in the cache unused.
    fn is_reused(&self) -> bool {
        self.used || self.idle_since.is_some()
    }

    /// Since when this connection, which is in the cache at `now`, has been
    /// idle; `None` when no request may use it any more.
    fn idle_since(&mut self, now: Instant) -> Option<Instant> {
        let since = *self.idle_since.get_or_insert(now);
        let reusable = !self.sender.is_closed()
            && !self.abandoned.load(Ordering::Acquire)
            && !self.watched.is_left()
            && !expired(since, now);
        reusable.then_some(since)
    }
}

impl Service<Request<Body>> for Http1Sender {
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = BoxFuture<Result<Response<Incoming>, BoxError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        if self.abandoned.load(Ordering::Acquire) {
            return Poll::Ready(Err("the connection was abandoned mid-exchange".into()));
        }
        // One made for the request is the best there is.
        if self.is_reused() && self.watched.is_left() {
            return Poll::Ready(Err("the connection's path was left".into()));
        }
        self.sender.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        self.used = true;
        self.idle_since = None;
        // What the request's form changes, to undo if it is not sent: the
        // next connection may speak HTTP/2.
        let uri = request.uri().clone();
        let host = request.headers().contains_key(header::HOST);
        let auth = request.headers().contains_key(header::PROXY_AUTHORIZATION);
        let request = match &self.form {
            Form::Absolute(auth) => absolute_form(request, auth.as_ref()),
            Form::Origin => origin_form(request),
        };
        let request = request.map(|body| self.upload.track(body));
        let sending = self.sender.try_send_request(request);
        Box::pin(async move {
            sending.await.map_err(|error| {
                send_error(error, |request| {
                    // The next connection tracks the body itself.
                    let mut request = request.map(|uploading| uploading.body);
                    *request.uri_mut() = uri;
                    if !host {
                        request.headers_mut().remove(header::HOST);
                    }
                    if !auth {
                        request.headers_mut().remove(header::PROXY_AUTHORIZATION);
                    }
                    request
                })
            })
        })
    }
}

/// Sends requests over one HTTP/2 connection, many at a time.
///
/// Each clone is checked out for one request, whose progress it records.
struct Http2Sender {
    sender: http2::SendRequest<Metered>,
    watched: Watched,
    /// Whether this is a clone: [`Shared`] gives the original to the request
    /// it made the connection for, and clones to the others.
    reused: bool,
    progress: Arc<Progress>,
    /// Set when a request on the connection stalled, after which no other
    /// starts on it: the connection may be dead, with nothing to say so. Those
    /// already on it go on.
    stalled: Arc<AtomicBool>,
}

impl Http2Sender {
    /// Whether another request may start on the connection.
    fn is_open(&self) -> bool {
        !self.sender.is_closed() && !self.stalled.load(Ordering::Acquire) && !self.watched.is_left()
    }

    /// What a [`Lease`] of this connection marks it by, and where it records
    /// the progress of its request.
    fn marks(&self) -> Marks<Progress> {
        let marks = (self.stalled.clone(), self.progress.clone());
        (marks, self.watched.clone())
    }
}

impl Clone for Http2Sender {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            watched: self.watched.clone(),
            reused: true,
            progress: Arc::default(),
            stalled: self.stalled.clone(),
        }
    }
}

impl Service<Request<Body>> for Http2Sender {
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = BoxFuture<Result<Response<Incoming>, BoxError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.sender.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        // HTTP/2 takes the scheme and authority from the absolute URI. The
        // user information is not put back when the request is not sent: no
        // other connection would send it either.
        strip_userinfo(&mut request);
        let request = request.map(|body| Metered {
            body,
            progress: self.progress.clone(),
        });
        let sending = self.sender.try_send_request(request);
        Box::pin(async move {
            sending
                .await
                .map_err(|error| send_error(error, |request| request.map(|metered| metered.body)))
        })
    }
}

/// `request` as HTTP/1.1 sends it to an origin server: the path and query as
/// the target, and the authority in `Host` unless the caller set one.
fn origin_form(mut request: Request<Body>) -> Request<Body> {
    set_host(&mut request);
    let target = request
        .uri()
        .path_and_query()
        .map_or_else(|| Uri::from_static("/"), |path| Uri::from(path.clone()));
    *request.uri_mut() = target;
    request
}

/// `request` as HTTP/1.1 sends it to a proxy (RFC 9112 §3.2.2): the absolute
/// URI as the target, without user information, the authority in `Host`
/// unless the caller set one, and `auth` as `Proxy-Authorization` unless the
/// caller set one.
fn absolute_form(mut request: Request<Body>, auth: Option<&HeaderValue>) -> Request<Body> {
    set_host(&mut request);
    if let Some(auth) = auth
        && !request.headers().contains_key(header::PROXY_AUTHORIZATION)
    {
        request
            .headers_mut()
            .insert(header::PROXY_AUTHORIZATION, auth.clone());
    }
    strip_userinfo(&mut request);
    request
}

/// Removes the user information from `request`'s absolute URI: neither an
/// absolute-form target nor HTTP/2's `:authority` may hold it (RFC 9110
/// §4.2.4, RFC 9113 §8.3.1).
fn strip_userinfo(request: &mut Request<Body>) {
    if let Some(target) = without_userinfo(request.uri()) {
        *request.uri_mut() = target;
    }
}

/// `uri`, an absolute one [`Dst::from_uri`] took, without its user
/// information. `None` where it has none.
pub(crate) fn without_userinfo(uri: &Uri) -> Option<Uri> {
    let (scheme, authority) = (uri.scheme()?, uri.authority()?);
    let (_, host) = authority.as_str().rsplit_once('@')?;
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    // Never fails: `Dst::from_uri` refused a host that is not valid without
    // the user information.
    Uri::try_from(format!("{scheme}://{host}{path}")).ok()
}

/// Sets `Host` to the request URI's authority unless the caller set one.
fn set_host(request: &mut Request<Body>) {
    let uri = request.uri();
    if let Some(authority) = uri.authority()
        && !request.headers().contains_key(header::HOST)
        && let Ok(host) = HeaderValue::from_str(host_header(authority, uri.scheme()).as_str())
    {
        request.headers_mut().insert(header::HOST, host);
    }
}

/// The `Host` header for `authority`: without user information, and without
/// the port when it is the scheme's default.
fn host_header(authority: &Authority, scheme: Option<&Scheme>) -> String {
    let default = match scheme {
        Some(scheme) if *scheme == Scheme::HTTPS => Some(443),
        Some(scheme) if *scheme == Scheme::HTTP => Some(80),
        _ => None,
    };
    match authority.port_u16() {
        Some(port) if Some(port) != default => format!("{}:{port}", authority.host()),
        _ => authority.host().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Attempts, BoxError, Dst, Form, GRACE, Held, Hop, Http1Io, Http1Sender, Http2Sender, Io,
        Lease, Observed, Origin, Origins, PING_AFTER, PINNED_DELAY, POOL_IDLE, Pins, Pool,
        Progress, Refused, Resumes, Sent, Setting, Sizing, Stay, StayFn, TokioExecutor, TokioIo,
        Unused, Wait, absolute_form, connect_to_first, fails_over, http1, http2, literal, open_by,
        origin_form, pinned_port, platform, shared, unless_held, unsent,
    };
    use crate::estimator::Estimator;
    use crate::monitor::Reading;
    use crate::platform::{ConnectionPath, PathState};
    use crate::timeout::Timeouts;
    use crate::tls::{Roots, Settings, Trust};
    use crate::{Body, Error, ErrorKind, TimeoutKind};
    use crate::{CostClass, Metering, NetworkFacts, NetworkId, NetworkQuality};
    use http::{HeaderValue, Request, Uri, header};
    use std::future::{Ready, ready};
    use std::io::IoSlice;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::watch;
    use tower_service::Service;

    /// No write is over the limit, none takes nothing, and every byte still
    /// arrives in order.
    #[tokio::test]
    async fn a_write_takes_no_more_than_the_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut io = Http1Io {
            io: Io::Tcp(Observed::new(
                platform::connect("127.0.0.1", port, None, &Held::default())
                    .await
                    .unwrap(),
                None,
                platform::round_trip_time,
            )),
            write_limit: 4,
            upload: Arc::default(),
        };
        let (mut server, _) = listener.accept().await.unwrap();
        assert_eq!(io.write(b"abcdef").await.unwrap(), 4);
        // Whole pieces, a small one before one over the limit, and an empty
        // one before it.
        for pieces in [&["ef", "gh", "i"][..], &["j", "klmno"], &["", "pqrstu"]] {
            let mut pieces: Vec<_> = pieces
                .iter()
                .map(|piece| IoSlice::new(piece.as_bytes()))
                .collect();
            let mut pieces = &mut pieces[..];
            while pieces.iter().any(|piece| !piece.is_empty()) {
                let written = io.write_vectored(pieces).await.unwrap();
                assert!((1..=4).contains(&written), "{written}");
                IoSlice::advance_slices(&mut pieces, written);
            }
        }
        io.shutdown().await.unwrap();
        let mut received = String::new();
        server.read_to_string(&mut received).await.unwrap();
        assert_eq!(received, "abcdefghijklmnopqrstu");
    }

    /// Makes a connection, failing the first time it is asked.
    #[derive(Clone, Default)]
    struct FailsFirst {
        calls: Arc<AtomicUsize>,
    }

    impl Service<()> for FailsFirst {
        type Response = u8;
        type Error = BoxError;
        type Future = Ready<Result<u8, BoxError>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, (): ()) -> Self::Future {
            ready(match self.calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err("the first connection fails".into()),
                _ => Ok(1),
            })
        }
    }

    /// A request whose attempt to make the shared connection already ended
    /// can be dropped while the next request makes one: the next request
    /// still gets its connection.
    #[tokio::test]
    async fn a_finished_wait_for_the_h2_connection_dropped_late_spares_the_next() {
        let mut pool = shared(FailsFirst::default(), |_| true);
        let mut first = pool.call(());
        assert!((&mut first).await.is_err());
        let second = pool.call(());
        drop(first);
        assert!(second.await.is_ok());
    }

    /// A connection that can be closed, numbered by the order it was made.
    #[derive(Clone)]
    struct Closable {
        number: usize,
        closed: Arc<AtomicBool>,
    }

    /// Makes a [`Closable`], counting how many it made.
    #[derive(Clone, Default)]
    struct MakesClosable {
        made: Arc<AtomicUsize>,
    }

    impl Service<()> for MakesClosable {
        type Response = Closable;
        type Error = BoxError;
        type Future = Ready<Result<Closable, BoxError>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, (): ()) -> Self::Future {
            ready(Ok(Closable {
                number: self.made.fetch_add(1, Ordering::SeqCst),
                closed: Arc::default(),
            }))
        }
    }

    /// A shared HTTP/2 connection that closed is replaced at the next
    /// checkout, even when another request held the lock while the request
    /// checking it out arrived.
    #[tokio::test]
    async fn a_closed_h2_connection_is_replaced_even_when_the_lock_was_held() {
        let mut pool = shared(MakesClosable::default(), |connection| {
            !connection.closed.load(Ordering::SeqCst)
        });
        let first = pool.call(()).await.expect("first connection");
        first.closed.store(true, Ordering::SeqCst);
        let held = pool.made.clone().lock_owned().await;
        let checkout = tokio::spawn(pool.call(()));
        tokio::task::yield_now().await;
        drop(held);
        let second = checkout
            .await
            .expect("the checkout task")
            .expect("second connection");
        assert!(!second.closed.load(Ordering::SeqCst));
        assert_eq!(second.number, 1);
    }

    #[test]
    fn origin_is_scheme_host_and_port_with_defaults_filled() {
        let dst = Dst::from_uri(&Uri::from_static("https://Example.com/a")).expect("origin");
        assert_eq!(
            dst,
            Dst {
                tls: true,
                host: "example.com".into(),
                port: 443,
                proxy: None,
                pinned: None,
                stay: None,
                gives_way: false,
            }
        );
        let dst = Dst::from_uri(&Uri::from_static("http://[::1]:8080/")).expect("origin");
        assert_eq!(
            dst,
            Dst {
                tls: false,
                host: "::1".into(),
                port: 8080,
                proxy: None,
                pinned: None,
                stay: None,
                gives_way: false,
            }
        );
    }

    /// The one route `setting` gives `dst`.
    async fn route(dst: &Dst, setting: Setting) -> Dst {
        let mut routes = dst
            .clone()
            .routes(&setting, &Pins::default(), None)
            .await
            .expect("routed");
        assert_eq!(routes.len(), 1);
        routes.remove(0)
    }

    #[tokio::test]
    async fn a_routed_origin_is_keyed_by_its_proxy_too() {
        let uri = Uri::from_static("http://example.com/");
        let direct = Dst::from_uri(&uri).expect("origin");
        let proxy = crate::Proxy::new("http://proxy.example:3128").expect("proxy");
        let routed = route(&direct, Setting::Fixed(proxy.clone())).await;
        assert_ne!(routed, direct);
        assert!(routed.forwarded());
        let tunnelled = route(
            &Dst::from_uri(&Uri::from_static("https://example.com/")).expect("origin"),
            Setting::Fixed(proxy.clone()),
        )
        .await;
        assert!(!tunnelled.forwarded());
        let other = route(
            &direct,
            Setting::Fixed(proxy.basic_auth("user", "password")),
        )
        .await;
        assert_ne!(other, routed);
        assert_eq!(route(&direct, Setting::Direct).await, direct);
    }

    #[tokio::test]
    async fn only_a_direct_https_origin_off_this_host_reads_https_records() {
        let origin = |uri| Dst::from_uri(&Uri::from_static(uri)).expect("origin");
        assert!(origin("https://example.com/").reads_https_records());
        for uri in [
            "http://example.com/",
            "https://localhost/",
            "https://app.localhost/",
            "https://127.0.0.1/",
            "https://[::1]/",
        ] {
            assert!(!origin(uri).reads_https_records(), "{uri}");
        }
        let proxy = crate::Proxy::new("http://proxy.example:3128").expect("proxy");
        let tunnelled = route(&origin("https://example.com/"), Setting::Fixed(proxy)).await;
        assert!(!tunnelled.reads_https_records());
    }

    fn pins(host: &str, addresses: &[&str]) -> Pins {
        let mut pins = Pins::default();
        let addresses = addresses
            .iter()
            .map(|address| address.parse().expect("an address"));
        pins.insert(host, addresses);
        pins
    }

    #[test]
    fn a_name_is_pinned_whatever_its_case_and_final_dot_and_an_ip_address_is_not() {
        for host in ["Pinned.test", "pinned.TEST."] {
            let pins = pins(host, &["192.0.2.1:0"]);
            assert!(pins.get("pinned.test").is_some(), "{host}");
            assert!(pins.get("pinned.test.").is_some(), "{host}");
            assert!(pins.get("www.pinned.test").is_none(), "{host}");
        }
        for host in ["192.0.2.9", "2001:db8::9"] {
            assert!(pins(host, &["192.0.2.1:0"]).get(host).is_none(), "{host}");
        }
    }

    /// The route of the origin `uri` names with `pins`, on a network.
    async fn pinned_route(uri: &'static str, setting: Setting, pins: &Pins) -> Dst {
        let (_number, network) = network();
        let origin = Dst::from_uri(&Uri::from_static(uri)).expect("origin");
        let routes = origin.routes(&setting, pins, network()).await;
        routes.expect("routed").remove(0)
    }

    #[tokio::test]
    async fn a_pinned_host_reads_no_https_records() {
        for addresses in [&["192.0.2.1:0"][..], &[]] {
            let pins = pins("example.com", addresses);
            let pinned = pinned_route("https://example.com/", Setting::Direct, &pins).await;
            assert!(!pinned.reads_https_records());
            let other = pinned_route("https://www.example.com/", Setting::Direct, &pins).await;
            assert!(other.reads_https_records());
        }
    }

    #[tokio::test]
    async fn the_addresses_of_a_pinned_host_say_whether_its_connection_leaves_this_host() {
        for (host, addresses, leaves) in [
            ("example.com", &["192.0.2.1:0"][..], true),
            ("example.com", &["127.0.0.1:0", "192.0.2.1:0"], true),
            ("example.com", &["127.0.0.1:0", "[::1]:0"], false),
            ("example.com", &["[::ffff:127.0.0.1]:0"], false),
            ("localhost", &["192.0.2.1:0"], true),
        ] {
            let pins = pins(host, addresses);
            let uri = if host == "localhost" {
                "http://localhost/"
            } else {
                "http://example.com/"
            };
            let direct = pinned_route(uri, Setting::Direct, &pins).await;
            assert_eq!(direct.stay.is_some(), leaves, "{host} at {addresses:?}");
            let proxy = crate::Proxy::new("http://proxy.example").expect("proxy");
            let proxied = pinned_route(uri, Setting::Fixed(proxy), &pins).await;
            assert!(proxied.stay.is_some(), "{host} at {addresses:?}");
        }
    }

    #[test]
    fn the_port_of_a_pinned_address_replaces_only_a_default_one() {
        let on = |port| ([192, 0, 2, 1], port).into();
        assert_eq!(pinned_port(on(0), 443, 443), 443);
        assert_eq!(pinned_port(on(8443), 443, 443), 8443);
        assert_eq!(pinned_port(on(0), 9443, 443), 9443);
        assert_eq!(pinned_port(on(8443), 9443, 443), 9443);
    }

    #[test]
    fn a_pinned_address_keeps_its_ipv6_zone() {
        let v6 = |zone| {
            let ip = "fe80::1".parse().expect("an address");
            literal(std::net::SocketAddrV6::new(ip, 0, 0, zone).into())
        };
        assert_eq!(v6(0), "fe80::1");
        assert_eq!(v6(3), "fe80::1%3");
        assert_eq!(literal(([192, 0, 2, 1], 80).into()), "192.0.2.1");
    }

    /// Tries one address for each of `outcomes`, told apart by port, which
    /// takes so many milliseconds to connect or to fail. The index of the one
    /// connected to, if any, and when each attempt started.
    async fn try_each(
        outcomes: &[(u64, bool)],
        delay: Option<Duration>,
    ) -> (Result<usize, ErrorKind>, Vec<u128>) {
        let addresses: Vec<std::net::SocketAddr> = (0..outcomes.len())
            .map(|index| ([192, 0, 2, 1], u16::try_from(index).expect("few")).into())
            .collect();
        let start = tokio::time::Instant::now();
        let started = std::cell::RefCell::new(Vec::new());
        let connected =
            connect_to_first(&addresses, delay, &Attempts::default(), |address, _held| {
                started.borrow_mut().push(start.elapsed().as_millis());
                let index = usize::from(address.port());
                let (takes, connects) = outcomes[index];
                async move {
                    tokio::time::sleep(Duration::from_millis(takes)).await;
                    if connects {
                        Ok(index)
                    } else {
                        Err(Error::with_source(ErrorKind::Connect, "refused"))
                    }
                }
            })
            .await;
        (
            connected.map_err(|error| error.kind()),
            started.into_inner(),
        )
    }

    /// Whether each of `started` is as `expected`, up to 5 ms late: tokio's
    /// timer rounds up to its next millisecond.
    #[track_caller]
    fn assert_started(started: &[u128], expected: &[u128]) {
        let same = started.len() == expected.len()
            && started
                .iter()
                .zip(expected)
                .all(|(at, due)| (*due..*due + 5).contains(at));
        assert!(same, "started {started:?}, expected {expected:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn pinned_addresses_are_tried_in_turn_without_a_race() {
        let outcomes = [(1000, false), (1000, true), (0, true)];
        let (connected, started) = try_each(&outcomes, None).await;
        assert_eq!(connected, Ok(1));
        assert_started(&started, &[0, 1000]);
    }

    #[tokio::test(start_paused = true)]
    async fn raced_pinned_addresses_are_tried_a_delay_apart() {
        // The first is slow and still wins; the third is never needed.
        let outcomes = [(400, true), (1000, true), (0, true)];
        let (connected, started) = try_each(&outcomes, Some(PINNED_DELAY)).await;
        assert_eq!(connected, Ok(0));
        assert_started(&started, &[0, 250]);

        // The second fails at once, so the third does not wait; the first,
        // failing later, does not hurry the fourth.
        let outcomes = [(300, false), (0, false), (9000, true), (0, true)];
        let (connected, started) = try_each(&outcomes, Some(PINNED_DELAY)).await;
        assert_eq!(connected, Ok(3));
        assert_started(&started, &[0, 250, 250, 500]);
    }

    #[tokio::test(start_paused = true)]
    async fn pinned_addresses_that_all_fail_fail_the_connection() {
        for delay in [None, Some(PINNED_DELAY)] {
            let (connected, started) = try_each(&[(10, false), (10, false)], delay).await;
            assert_eq!(connected, Err(ErrorKind::Connect));
            assert_eq!(started.len(), 2);
            assert_eq!(try_each(&[], delay).await.0, Err(ErrorKind::Connect));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_pinned_address_gives_way_and_may_still_connect() {
        // The first is held after 10 ms and let go on after 500; the last
        // connects before that, or fails.
        for (last_connects, delay) in [(true, None), (false, None), (true, Some(PINNED_DELAY))] {
            let addresses = [1, 2].map(|port| ([192, 0, 2, 1], port).into());
            let attempts = Attempts::default();
            let dropped = std::cell::Cell::new(false);
            let start = tokio::time::Instant::now();
            let connected = connect_to_first(&addresses, delay, &attempts, |address, held| {
                let dropped = &dropped;
                async move {
                    if address.port() == 2 {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        return last_connects
                            .then_some(2)
                            .ok_or_else(|| Error::with_source(ErrorKind::Connect, "refused"));
                    }
                    let _attempt = OnDrop(|| dropped.set(true));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    held.set(Some(std::io::ErrorKind::NetworkDown.into()));
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    held.set(None);
                    Ok(1)
                }
            })
            .await
            .expect("one connects");
            let (port, after) = if last_connects { (2, 110) } else { (1, 510) };
            assert_eq!(connected, port);
            assert_started(&[start.elapsed().as_millis()], &[after]);
            assert!(dropped.get(), "the attempt is over");
        }
    }

    /// Calls the closure when dropped.
    struct OnDrop<F: Fn()>(F);

    impl<F: Fn()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// The source of the connect timeout that ends `opening`.
    async fn timeout_source<T: std::fmt::Debug>(
        attempts: &Attempts,
        opening: impl Future<Output = Result<T, Error>>,
    ) -> Option<std::io::ErrorKind> {
        use std::error::Error as _;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let error = open_by(deadline, attempts, opening)
            .await
            .expect_err("times out");
        assert_eq!(error.kind(), ErrorKind::Timeout(TimeoutKind::Connect));
        let source = error.source()?.downcast_ref::<std::io::Error>();
        Some(source.expect("the system's error").kind())
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_timeout_says_why_an_attempt_is_still_held() {
        use std::io::ErrorKind::{NetworkDown, NetworkUnreachable};
        let addresses = [1, 2].map(|port| ([192, 0, 2, 1], port).into());

        // The first is held, the second goes on after it was: the reason is
        // the first's.
        let attempts = Attempts::default();
        let opening = connect_to_first(&addresses, None, &attempts, |address, held| async move {
            if address.port() == 1 {
                held.set(Some(NetworkDown.into()));
            } else {
                held.set(Some(NetworkUnreachable.into()));
                tokio::time::sleep(Duration::from_millis(100)).await;
                held.set(None);
            }
            std::future::pending::<Result<(), Error>>().await
        });
        assert_eq!(timeout_source(&attempts, opening).await, Some(NetworkDown));

        // The second connects, so what times out afterwards, as a tunnel
        // does, is not for the first.
        let attempts = Attempts::default();
        let opening = async {
            let connecting = |address: std::net::SocketAddr, held: Held| async move {
                if address.port() == 1 {
                    held.set(Some(NetworkDown.into()));
                    std::future::pending::<()>().await;
                }
                Ok(address.port())
            };
            let connected = connect_to_first(&addresses, None, &attempts, connecting).await?;
            assert_eq!(connected, 2);
            std::future::pending::<Result<(), Error>>().await
        };
        assert_eq!(timeout_source(&attempts, opening).await, None);
    }

    #[tokio::test]
    async fn a_failure_while_an_attempt_is_held_keeps_its_own_cause() {
        use std::error::Error as _;
        let attempts = Attempts::default();
        let held = attempts.start();
        held.set(Some(std::io::ErrorKind::NetworkDown.into()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let refused = async { Err::<(), _>(Error::with_source(ErrorKind::Connect, "refused")) };
        let error = open_by(deadline, &attempts, refused)
            .await
            .expect_err("refused");
        assert_eq!(error.source().expect("a cause").to_string(), "refused");
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_route_gives_way_only_to_another_and_once_every_address_is_held() {
        // Whether another route is left, whether the second address connects,
        // and what comes of the route: the address connected to, if any.
        for (gives_way, second_connects, expected) in [
            (true, false, None),
            (true, true, Some(2)),
            (false, false, Some(1)),
        ] {
            let addresses = [1, 2].map(|port| ([192, 0, 2, 1], port).into());
            let attempts = Attempts::default();
            let connecting =
                connect_to_first(&addresses, None, &attempts, |address, held| async move {
                    if address.port() == 2 && second_connects {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        return Ok(2);
                    }
                    held.set(Some(std::io::ErrorKind::NetworkDown.into()));
                    if address.port() == 2 {
                        return std::future::pending().await;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok(1)
                });
            match unless_held(&attempts, gives_way, connecting).await {
                Ok(port) => assert_eq!(Some(port), expected),
                Err(error) => {
                    assert_eq!(expected, None);
                    assert_eq!(error.kind(), ErrorKind::Connect);
                    assert!(fails_over(&error));
                }
            }
        }
    }

    /// Answers every connection with one `200 OK` whose body is `body`,
    /// on loopback, for the rest of the test, and leaves closing it to the
    /// client.
    async fn answering(body: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buffer = [0; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = stream.read(&mut buffer).await;
                });
            }
        });
        address
    }

    /// A loopback port nothing listens on.
    ///
    /// A port just freed would not do: the system may give it to a test that
    /// runs beside this one, or to the client's own end of the connection,
    /// which then opens. It never hands out port 1.
    fn closed_port() -> u16 {
        1
    }

    /// The origin at `origin`, reached through each of `proxies` in turn,
    /// `None` being the origin directly.
    fn routes(origin: std::net::SocketAddr, proxies: &[Option<u16>]) -> Vec<Dst> {
        proxies
            .iter()
            .map(|port| Dst {
                tls: false,
                host: origin.ip().to_string(),
                port: origin.port(),
                proxy: port.map(|port| Hop {
                    host: "127.0.0.1".into(),
                    port,
                    auth: None,
                }),
                pinned: None,
                stay: None,
                gives_way: false,
            })
            .collect()
    }

    /// The response, and the connection it holds.
    fn answered(sent: Result<Sent, Error>) -> (http::Response<hyper::body::Incoming>, Lease) {
        match sent.expect("a response") {
            Sent::Answered(response, lease) => (response, lease),
            Sent::Moved(_) => panic!("the network changed"),
        }
    }

    async fn body(pool: &Pool, routes: Vec<Dst>, origin: std::net::SocketAddr) -> String {
        let request = Request::get(format!("http://{origin}/"))
            .body(Body::empty())
            .expect("request");
        let (response, lease) = answered(pool.send(routes, request).await);
        let bytes = collect(response).await;
        lease.release();
        String::from_utf8(bytes).expect("utf-8")
    }

    /// The body of `response`, to its end.
    async fn collect(response: http::Response<hyper::body::Incoming>) -> Vec<u8> {
        use http_body::Body as _;
        let mut incoming = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut incoming).poll_frame(cx)).await
        {
            if let Ok(data) = frame.expect("a frame").into_data() {
                bytes.extend_from_slice(&data);
            }
        }
        bytes
    }

    /// Answers every request on every connection with a `200 OK`, on
    /// loopback, for the rest of the test.
    async fn keeping_alive() -> std::net::SocketAddr {
        use hyper::service::service_fn;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let service = service_fn(|_| async {
                    Ok::<_, Error>(http::Response::new(Body::from("again")))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), service),
                );
            }
        });
        address
    }

    fn origins(pool: &Pool) -> usize {
        (pool.origins)()
    }

    /// An origin leaves the pool when its last connection does: at once when
    /// the last request leaves none, else when the idle one endings.
    #[tokio::test]
    async fn an_origin_with_no_connection_and_no_request_leaves_the_pool() {
        let pool = Pool::new(Timeouts::default(), Trust::platform(), None, false);
        let first = answering("first").await;
        let second = answering("second").await;
        let closed = closed_port();

        let error = pool
            .send(
                routes(first, &[Some(closed)]),
                Request::get(format!("http://{first}/"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect_err("nothing listens there");
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert_eq!(origins(&pool), 0, "an origin never connected to");

        let request = Request::get(format!("http://{first}/"))
            .body(Body::empty())
            .expect("request");
        let response = answered(pool.send(routes(first, &[None]), request).await);
        assert_eq!(origins(&pool), 1, "a request is in flight");
        drop(response);
        assert_eq!(origins(&pool), 0, "its connection was abandoned");

        for origin in [first, second] {
            body(&pool, routes(origin, &[None]), origin).await;
        }
        assert_eq!(origins(&pool), 2, "each has an idle connection");
        tokio::time::pause();
        tokio::time::sleep(POOL_IDLE * 2).await;
        assert_eq!(origins(&pool), 0);
    }

    /// A connection whose timer is late, as when its runtime is not driven, is
    /// dropped by the next request to the origin instead of handed to it.
    #[tokio::test(start_paused = true)]
    async fn an_expired_connection_is_dropped_at_the_next_checkout() {
        let made = AtomicUsize::new(0);
        let origins = Origins::new(
            move || {
                let number = made.fetch_add(1, Ordering::SeqCst);
                Origin::new(number, |_, _, _| Unused {
                    http1_since: None,
                    http2: true,
                })
            },
            Arc::new(|| None),
            Arc::new(|| None),
            Arc::default(),
        );
        let dst = Dst::from_uri(&Uri::from_static("https://example.com/")).expect("origin");
        let advance = tokio::time::advance;

        let (long, first) = Origins::enter(&origins, &dst);
        advance(POOL_IDLE * 2).await;
        let (short, second) = Origins::enter(&origins, &dst);
        assert_eq!(second, first, "a request is using it");
        drop((long, short));
        // The timer never fires.
        for (_, reaper) in super::lock(&origins).reapers.drain() {
            reaper.abort();
        }

        advance(POOL_IDLE * 9 / 10).await;
        let (in_flight, reused) = Origins::enter(&origins, &dst);
        assert_eq!(reused, first, "it has not expired");
        drop(in_flight);
        for (_, reaper) in super::lock(&origins).reapers.drain() {
            reaper.abort();
        }

        advance(POOL_IDLE).await;
        assert_eq!(super::lock(&origins).entries.len(), 1, "its timer is late");
        let (_in_flight, fresh) = Origins::enter(&origins, &dst);
        assert_ne!(fresh, first, "it expired");
    }

    /// An `https` origin that answers over HTTP/2, what trusts it, and what
    /// receives the end of each connection to it. It never answers `/hang`,
    /// and tells the receiver when it is asked for that instead.
    async fn h2_origin() -> (Uri, Trust, tokio::sync::mpsc::UnboundedReceiver<()>) {
        use hyper::service::service_fn;
        use rustls::crypto::ring::default_provider;

        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a self-signed certificate");
        let certificate = key.cert.der().clone();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .expect("the key matches the certificate");
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ended, endings) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let tls = acceptor.accept(tcp).await.expect("a handshake");
                let ended = ended.clone();
                tokio::spawn(async move {
                    let service = service_fn(|request: Request<hyper::body::Incoming>| {
                        let asked = ended.clone();
                        async move {
                            if request.uri().path() == "/hang" {
                                let _ = asked.send(());
                                std::future::pending::<()>().await;
                            }
                            Ok::<_, Error>(http::Response::new(Body::from("hello")))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                    let _ = ended.send(());
                });
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).expect("a valid root");
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let trust = Trust::Fixed(Arc::new(crate::tls::with_alpn(config)));
        let origin = format!("https://localhost:{}/", address.port());
        (origin.parse().expect("uri"), trust, endings)
    }

    /// An HTTP/2 connection is idle only while no request uses it, and then
    /// closes after the same time.
    #[tokio::test]
    async fn an_h2_connection_closes_an_idle_timeout_after_its_last_request() {
        use tokio::time::{Instant, pause, sleep};

        let (origin, trust, mut endings) = h2_origin().await;
        let pool = Pool::new(Timeouts::default(), trust, None, false);
        let send = || {
            let request = Request::get(origin.clone())
                .body(Body::empty())
                .expect("request");
            pool.send(vec![Dst::from_uri(&origin).expect("origin")], request)
        };

        let used = answered(send().await);
        drop(answered(send().await));
        pause();
        sleep(POOL_IDLE * 2).await;
        assert!(endings.try_recv().is_err(), "a request was using it");
        assert_eq!(used.0.version(), http::Version::HTTP_2);

        // The clock is still paused, so the pool counts from this instant too.
        let idle = Instant::now();
        drop(used);
        endings.recv().await.expect("the server still runs");
        let elapsed = idle.elapsed();
        assert!(
            elapsed >= POOL_IDLE && elapsed < POOL_IDLE * 2,
            "{elapsed:?}"
        );
        assert_eq!(origins(&pool), 0);
    }

    /// A network the test leaves by adding to the number it sends.
    fn network() -> (tokio::sync::watch::Sender<u64>, Arc<StayFn>) {
        let (number, now) = tokio::sync::watch::channel(0);
        (number, Arc::new(move || Some(Stay::current(&now))))
    }

    /// The connections of a network that was left close at once; one to this
    /// host stays, and so do those of the next network.
    #[tokio::test]
    async fn idle_connections_close_when_their_network_is_left() {
        let (number, network) = network();
        let pool = Pool::on(Timeouts::default(), Trust::platform(), network);
        let origin = answering("origin").await;
        let proxy = answering("proxy").await.port();
        // A reaper that starts for the connection to this host closes the
        // other one too.
        body(&pool, routes(origin, &[None]), origin).await;
        let proxied = async || {
            let mut routes = routes(origin, &[Some(proxy)]);
            routes[0].stay = pool.stay();
            assert_eq!(body(&pool, routes, origin).await, "proxy");
        };
        for _ in 0..2 {
            proxied().await;
            assert_eq!(origins(&pool), 2);
            number.send_modify(|number| *number += 1);
            tokio::time::timeout(Duration::from_secs(10), async {
                while origins(&pool) == 2 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("it does not wait for the idle timeout");
            assert_eq!(origins(&pool), 1);
        }
    }

    /// As above, when the network is left before the task that closes them
    /// first runs.
    #[tokio::test]
    async fn an_idle_connection_closes_when_its_network_is_left_at_once() {
        let (number, network) = network();
        let pool = Pool::on(Timeouts::default(), Trust::platform(), network);
        let origin = answering("origin").await;
        let mut routes = routes(origin, &[None]);
        routes[0].stay = pool.stay();
        body(&pool, routes, origin).await;
        assert_eq!(origins(&pool), 1);
        number.send_modify(|number| *number += 1);
        tokio::time::timeout(Duration::from_secs(10), async {
            while origins(&pool) > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("it does not wait for the idle timeout");
    }

    /// A request given routes of a network that was left comes back for new
    /// ones, though a connection is waiting for it.
    #[tokio::test]
    async fn a_request_for_a_network_that_was_left_comes_back_unsent() {
        let (number, network) = network();
        let pool = Pool::on(Timeouts::default(), Trust::platform(), network);
        let origin = answering("origin").await;
        let mut routes = routes(origin, &[None]);
        routes[0].stay = pool.stay();
        body(&pool, routes.clone(), origin).await;
        number.send_modify(|number| *number += 1);
        let request = Request::get("http://example.com/")
            .body(Body::empty())
            .expect("request");
        match pool.send(routes, request).await.expect("no failure") {
            Sent::Moved(request) => assert_eq!(request.uri(), "http://example.com/"),
            Sent::Answered(..) => panic!("it was sent"),
        }
    }

    #[tokio::test]
    async fn only_a_connection_that_leaves_the_host_belongs_to_a_network() {
        let (_number, network) = network();
        for (uri, leaves) in [
            ("http://example.com/", true),
            ("http://192.0.2.1/", true),
            ("http://localhost.example.com/", true),
            ("http://LOCALHOST/", false),
            ("http://app.localhost/", false),
            ("http://127.0.0.2/", false),
            ("http://[::1]/", false),
        ] {
            let dst = || Dst::from_uri(&uri.parse().expect("uri")).expect("origin");
            let direct = dst()
                .routes(&Setting::Direct, &Pins::default(), network())
                .await;
            assert_eq!(direct.expect("routed")[0].stay.is_some(), leaves, "{uri}");
            // A proxy on this host sends it on over the network.
            let proxy = crate::Proxy::new("http://127.0.0.1:3128").expect("proxy");
            let proxied = dst()
                .routes(&Setting::Fixed(proxy), &Pins::default(), network())
                .await;
            assert!(proxied.expect("routed")[0].stay.is_some(), "{uri}");
        }
    }

    /// A stand-in for the monitor, which has published one reading.
    struct Monitor(watch::Sender<Reading>);

    impl Monitor {
        /// Publishes that `ended` more blocks on the process's traffic ended,
        /// on the network it was on.
        fn publish(&self, ended: u64) {
            self.0.send_modify(|reading| reading.resumes += ended);
        }
    }

    /// A pool on one network throughout, and what tells it of a resume.
    fn monitored(trust: Trust) -> (Pool, Monitor) {
        let (readings, published) = watch::channel(Reading {
            facts: NetworkFacts::UNKNOWN,
            // Blocks that ended before the client was made.
            resumes: 3,
        });
        let (stay, now) = watch::channel(0);
        let pool = Pool::watching(
            Timeouts::default(),
            trust,
            None,
            false,
            Arc::new(move || {
                let _open = &stay;
                Some(Stay::current(&now))
            }),
            Arc::new(move || Some(Resumes::current(&published))),
            Arc::new(platform::connection_path),
        );
        (pool, Monitor(readings))
    }

    /// Answers every request with the number of the connection it came on,
    /// counted from 0.
    async fn numbering() -> std::net::SocketAddr {
        use hyper::service::service_fn;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut accepted = 0_usize;
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let number = accepted;
                accepted += 1;
                let service = service_fn(move |_| async move {
                    Ok::<_, Error>(http::Response::new(Body::from(number.to_string())))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), service),
                );
            }
        });
        address
    }

    /// [`routes`] to `origin` itself, over the network `pool` is on.
    fn over_network(pool: &Pool, origin: std::net::SocketAddr) -> Vec<Dst> {
        let mut routes = routes(origin, &[None]);
        routes[0].stay = pool.stay();
        routes
    }

    /// The task that closes idle connections does not get to run between the
    /// resume and the request, so the request itself must pass the old
    /// connection over.
    #[tokio::test]
    async fn a_connection_idle_through_a_block_is_not_used_after_it() {
        let (pool, monitor) = monitored(Trust::platform());
        let origin = numbering().await;
        let get = async || body(&pool, over_network(&pool, origin), origin).await;
        assert_eq!(get().await, "0");
        monitor.publish(0);
        assert_eq!(get().await, "0", "no block ended");
        monitor.publish(1);
        assert_eq!(get().await, "1");
        assert_eq!(get().await, "1", "one made after the block is kept");
        // Two that ended between two readings.
        monitor.publish(2);
        assert_eq!(get().await, "2");
    }

    #[tokio::test]
    async fn an_idle_connection_closes_when_a_block_ends() {
        let (pool, monitor) = monitored(Trust::platform());
        let origin = numbering().await;
        // The block ends before the task that closes them first runs, then
        // while that task sleeps.
        for (number, asleep) in [("0", false), ("1", true)] {
            let answer = body(&pool, over_network(&pool, origin), origin).await;
            assert_eq!(answer, number);
            if asleep {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(origins(&pool), 1);
            monitor.publish(1);
            tokio::time::timeout(Duration::from_secs(10), async {
                while origins(&pool) > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("it does not wait for the idle timeout");
        }
    }

    /// The exchange ends as it would have, and its connection with it.
    #[tokio::test]
    async fn an_http1_connection_in_use_when_a_block_ends_is_not_reused() {
        let (pool, monitor) = monitored(Trust::platform());
        let origin = numbering().await;
        let request = Request::get("/").body(Body::empty()).expect("request");
        let (response, lease) = answered(pool.send(over_network(&pool, origin), request).await);
        monitor.publish(1);
        assert_eq!(collect(response).await, b"0");
        lease.release();
        assert_eq!(origins(&pool), 0, "it went back to the pool");
        let next = body(&pool, over_network(&pool, origin), origin).await;
        assert_eq!(next, "1");
    }

    /// A request that waits for its response goes on for longer than one
    /// whose network was left would, and no later request joins it.
    #[tokio::test]
    async fn an_h2_connection_in_use_when_a_block_ends_keeps_its_request_and_takes_no_more() {
        let (origin, trust, mut events) = h2_origin().await;
        let (pool, monitor) = monitored(trust);
        let send = |path: &str| {
            let uri: Uri = format!("{origin}{path}").parse().expect("uri");
            let mut dst = Dst::from_uri(&uri).expect("origin");
            dst.stay = pool.stay();
            let request = Request::get(uri).body(Body::empty()).expect("request");
            pool.send(vec![dst], request)
        };
        let mut waiting = tokio::spawn(send("hang"));
        events.recv().await.expect("the request arrived");
        monitor.publish(1);

        let next = answered(send("").await);
        assert_eq!(next.0.version(), http::Version::HTTP_2);
        drop(next);
        tokio::time::pause();
        let grace = tokio::time::timeout(GRACE * 3, &mut waiting).await;
        assert!(grace.is_err(), "the request failed: {grace:?}");
        tokio::time::resume();
        assert!(events.try_recv().is_err(), "a connection closed");
        // The old connection held only that request, or it would stay open.
        waiting.abort();
        let closed = tokio::time::timeout(Duration::from_secs(10), events.recv()).await;
        assert_eq!(closed, Ok(Some(())));
        assert_eq!(origins(&pool), 1, "the new one is idle");
    }

    /// The first handshake is never answered, as after a block that dropped
    /// it. The request does not wait for its timeout, nor come back to its
    /// caller.
    #[tokio::test]
    async fn a_request_still_connecting_when_a_block_ends_starts_over() {
        // A build without `crypto-ring` takes the process's provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Android's verifier is unavailable outside an app, and no handshake
        // gets as far as a certificate.
        let (pool, monitor) = monitored(Trust::new(Settings {
            roots: Roots::Only(Vec::new()),
            identity: None,
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut routes = over_network(&pool, listener.local_addr().unwrap());
        routes[0].tls = true;
        let request = Request::get("/").body(Body::empty()).expect("request");
        let sent = tokio::spawn(pool.send(routes, request));
        let accept = async || {
            let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept());
            accepted.await.expect("an attempt").expect("accept").0
        };
        let mut first = accept().await;
        // Its handshake has begun.
        let mut hello = [0; 1];
        first.read_exact(&mut hello).await.expect("a ClientHello");
        monitor.publish(1);
        let mut second = accept().await;
        second.read_exact(&mut hello).await.expect("a ClientHello");
        assert!(!sent.is_finished());
        let mut rest = Vec::new();
        // The first was closed. A reset is a close too.
        let _ = first.read_to_end(&mut rest).await;
        assert_eq!(origins(&pool), 1);
        sent.abort();
    }

    /// A block ends while a request is being given the idle connection. That
    /// request may get either; the next one never gets the old one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_handed_out_as_a_block_ends_is_not_reused() {
        let (pool, monitor) = monitored(Trust::platform());
        let (pool, monitor) = (Arc::new(pool), Arc::new(monitor));
        let origin = numbering().await;
        for _ in 0..200 {
            let old = body(&pool, over_network(&pool, origin), origin).await;
            let start = Arc::new(tokio::sync::Barrier::new(2));
            let request = tokio::spawn({
                let (pool, start) = (pool.clone(), start.clone());
                async move {
                    start.wait().await;
                    body(&pool, over_network(&pool, origin), origin).await
                }
            });
            let resume = tokio::spawn({
                let monitor = monitor.clone();
                async move {
                    start.wait().await;
                    monitor.publish(1);
                }
            });
            request.await.expect("it is answered");
            resume.await.expect("published");
            let next = body(&pool, over_network(&pool, origin), origin).await;
            assert_ne!(next, old);
        }
    }

    /// How long `wait` takes to fail from now, and as what.
    async fn failure(wait: &mut Wait) -> (Duration, ErrorKind) {
        let start = tokio::time::Instant::now();
        let error = std::future::poll_fn(|cx| wait.poll_failed(cx)).await;
        // tokio's timer rounds up to its next millisecond.
        let elapsed = Duration::from_secs(start.elapsed().as_secs());
        (elapsed, error.kind())
    }

    #[tokio::test(start_paused = true)]
    async fn an_exchange_fails_a_grace_period_after_its_network_is_left() {
        const READ_STALL: Duration = Duration::from_secs(30);
        let second = Duration::from_secs(1);
        let (number, network) = network();
        let progress = Arc::<Progress>::default();
        let wait = |read_stall| Wait::new(read_stall, progress.clone(), None, network(), None);

        let mut stays = wait(READ_STALL);
        assert_eq!(
            failure(&mut stays).await,
            (READ_STALL, ErrorKind::Timeout(TimeoutKind::ReadStall))
        );

        // The network is left while the first of these waits, and before the
        // other two start to.
        let mut leaves = wait(READ_STALL);
        let mut progresses = wait(READ_STALL);
        let mut short = wait(second);
        let leave = async {
            tokio::time::sleep(second * 10).await;
            number.send_modify(|number| *number += 1);
        };
        let (failed, ()) = tokio::join!(failure(&mut leaves), leave);
        assert_eq!(failed, (second * 10 + GRACE, ErrorKind::NetworkChanged));

        let progressing = async {
            tokio::time::sleep(second * 2).await;
            progress.record();
        };
        let (failed, ()) = tokio::join!(failure(&mut progresses), progressing);
        assert_eq!(failed, (second * 2 + GRACE, ErrorKind::NetworkChanged));
        assert_eq!(
            failure(&mut short).await,
            (second, ErrorKind::NetworkChanged)
        );
    }

    /// What a test makes the platform say of each connection's path, in the
    /// order the connections were made.
    type Paths = Arc<std::sync::Mutex<Vec<watch::Sender<PathState>>>>;

    /// A pool on no known network, and the paths of its connections.
    fn on_paths(trust: Trust) -> (Pool, Paths) {
        let paths = Paths::default();
        let made = paths.clone();
        let path = move |_: &platform::Stream| {
            let (state, now) = watch::channel(PathState::default());
            super::lock(&made).push(state);
            Some(ConnectionPath::new(now))
        };
        let timeouts = Timeouts::default();
        let pool = Pool::watching(
            timeouts,
            trust,
            None,
            false,
            Arc::new(|| None),
            Arc::new(|| None),
            Arc::new(path),
        );
        (pool, paths)
    }

    fn made(paths: &Paths) -> usize {
        super::lock(paths).len()
    }

    fn set_viable(paths: &Paths, connection: usize, viable: bool) {
        super::lock(paths)[connection].send_modify(|path| path.set_viable(viable));
    }

    fn better_path(paths: &Paths, connection: usize) {
        super::lock(paths)[connection].send_modify(PathState::better_path);
    }

    #[tokio::test]
    async fn an_idle_connection_closes_when_its_own_path_is_left() {
        let (pool, paths) = on_paths(Trust::platform());
        let origin = answering("origin").await;
        let leave: [fn(&Paths, usize); 2] =
            [|paths, last| set_viable(paths, last, false), better_path];
        for (last, leave) in leave.into_iter().enumerate() {
            body(&pool, routes(origin, &[None]), origin).await;
            assert_eq!((origins(&pool), made(&paths)), (1, last + 1));
            leave(&paths, last);
            tokio::time::timeout(Duration::from_secs(10), async {
                while origins(&pool) > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("it does not wait for the idle timeout");
        }
    }

    /// A better path breaks nothing: the exchange on an HTTP/1.1 connection
    /// ends as it would have, and the connection after it.
    #[tokio::test]
    async fn an_http1_exchange_outlives_a_better_path_and_its_connection_does_not() {
        let (pool, paths) = on_paths(Trust::platform());
        let origin = answering("origin").await;
        let request = Request::get(format!("http://{origin}/"))
            .body(Body::empty())
            .expect("request");
        let (response, lease) = answered(pool.send(routes(origin, &[None]), request).await);
        better_path(&paths, 0);
        assert_eq!(collect(response).await, b"origin");
        lease.release();
        assert_eq!(origins(&pool), 0, "its connection is not kept");
    }

    #[tokio::test]
    async fn an_h2_connection_with_a_better_path_keeps_its_requests_and_takes_no_more() {
        const BOUND: Duration = Duration::from_secs(10);
        let (origin, trust, mut endings) = h2_origin().await;
        let (pool, paths) = on_paths(trust);
        let send = || {
            let request = Request::get(origin.clone())
                .body(Body::empty())
                .expect("request");
            pool.send(vec![Dst::from_uri(&origin).expect("origin")], request)
        };

        let first = answered(send().await);
        better_path(&paths, 0);
        let second = answered(send().await);
        assert_eq!(made(&paths), 2, "the next request has its own connection");
        drop(answered(send().await));
        assert_eq!(made(&paths), 2, "which later ones share");

        assert!(endings.try_recv().is_err(), "the first one is in use");
        let (response, lease) = first;
        let hello = collect(response).await;
        assert_eq!(hello, b"hello");
        lease.release();
        tokio::time::timeout(BOUND, endings.recv())
            .await
            .expect("it closes with its last request")
            .expect("the server runs");
        drop(second);
    }

    /// Over either protocol, a request on a connection that is no longer
    /// viable fails after the grace period.
    #[tokio::test]
    async fn a_request_on_a_connection_that_is_not_viable_fails_as_a_network_change() {
        use tokio::time::{Instant, pause, resume};

        let (h2, trust, mut asked) = h2_origin().await;
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http1: Uri = format!("http://{}/", silent.local_addr().unwrap())
            .parse()
            .expect("uri");
        let (pool, paths) = on_paths(trust);
        for (connection, origin) in [h2, http1].into_iter().enumerate() {
            let request = Request::get(format!("{origin}hang"))
                .body(Body::empty())
                .expect("request");
            let dst = Dst::from_uri(&origin).expect("origin");
            let mut sent = pool.send(vec![dst], request);
            // The request is in flight once the server has some of it.
            let mut open = None;
            let arrives = async {
                if connection == 0 {
                    asked.recv().await.expect("the server runs");
                } else {
                    let (mut tcp, _) = silent.accept().await.expect("a connection");
                    tcp.read_u8().await.expect("a request");
                    open = Some(tcp);
                }
            };
            tokio::select! {
                _ = &mut sent => panic!("nothing answers"),
                () = arrives => {}
            }
            pause();
            let start = Instant::now();
            set_viable(&paths, connection, false);
            let error = sent.await.expect_err("nothing answers");
            assert_eq!(error.kind(), ErrorKind::NetworkChanged, "{origin}");
            assert!(start.elapsed() < GRACE * 2, "{:?}", start.elapsed());
            resume();
            drop(open);
        }
    }

    /// A better path that was there when the connection was made does not
    /// count: the next connection would not take it either.
    #[tokio::test]
    async fn a_connection_made_beside_a_better_path_is_reused() {
        let connections = Arc::<AtomicUsize>::default();
        let made = connections.clone();
        let path = move |_: &platform::Stream| {
            made.fetch_add(1, Ordering::SeqCst);
            let (state, now) = watch::channel(PathState::default());
            let path = ConnectionPath::new(now);
            state.send_modify(PathState::better_path);
            Some(path)
        };
        let pool = Pool::watching(
            Timeouts::default(),
            Trust::platform(),
            None,
            false,
            Arc::new(|| None),
            Arc::new(|| None),
            Arc::new(path),
        );
        let origin = keeping_alive().await;
        for _ in 0..3 {
            body(&pool, routes(origin, &[None]), origin).await;
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    /// One that lost its path while it was being made, and was put to use
    /// without one, is left once its first request ends, viable again or not.
    #[tokio::test]
    async fn a_connection_put_to_use_while_not_viable_is_not_reused() {
        let paths = Paths::default();
        let made_paths = paths.clone();
        let path = move |_: &platform::Stream| {
            let (state, now) = watch::channel(PathState::default());
            let path = ConnectionPath::new(now);
            state.send_modify(|path| path.set_viable(false));
            super::lock(&made_paths).push(state);
            Some(path)
        };
        let pool = Pool::watching(
            Timeouts::default(),
            Trust::platform(),
            None,
            false,
            Arc::new(|| None),
            Arc::new(|| None),
            Arc::new(path),
        );
        let origin = keeping_alive().await;
        for connection in 0..2 {
            let request = Request::get(format!("http://{origin}/"))
                .body(Body::empty())
                .expect("request");
            let (response, lease) = answered(pool.send(routes(origin, &[None]), request).await);
            assert_eq!(made(&paths), connection + 1, "each has its own");
            set_viable(&paths, connection, true);
            assert_eq!(collect(response).await, b"again");
            lease.release();
            assert_eq!(origins(&pool), 0, "its connection is not kept");
        }
    }

    /// One left between the pool's look at the idle connections and the
    /// checkout is refused there, so another is tried.
    #[tokio::test]
    async fn an_http1_connection_whose_path_is_left_is_ready_only_for_its_first_request() {
        let (io, _server) = tokio::io::duplex(1024);
        let (sender, driver) = http1::handshake(TokioIo::new(io)).await.expect("handshake");
        tokio::spawn(driver);
        let (state, now) = watch::channel(PathState::default());
        let mut sender = Http1Sender {
            sender,
            watched: super::Watched {
                meter: None,
                path: Some(ConnectionPath::new(now)),
                remote: None,
            },
            form: Form::Origin,
            abandoned: Arc::default(),
            upload: Arc::default(),
            used: false,
            idle_since: None,
        };
        state.send_modify(PathState::better_path);
        let ready = async |sender: &mut Http1Sender| {
            std::future::poll_fn(|cx| Service::poll_ready(sender, cx)).await
        };
        ready(&mut sender).await.expect("it was made for this one");
        sender.used = true;
        ready(&mut sender).await.expect_err("another is better");
    }

    #[tokio::test(start_paused = true)]
    async fn an_exchange_fails_a_grace_period_after_its_connection_stops_being_viable() {
        const READ_STALL: Duration = Duration::from_secs(30);
        let second = Duration::from_secs(1);
        let (state, now) = watch::channel(PathState::default());
        let (number, network) = network();
        let wait = || {
            let path = ConnectionPath::new(now.clone());
            Wait::new(READ_STALL, Arc::default(), None, network(), Some(path))
        };
        let read_stall = ErrorKind::Timeout(TimeoutKind::ReadStall);

        // A better path takes nothing from a request in flight.
        let mut stays = wait();
        state.send_modify(PathState::better_path);
        assert_eq!(failure(&mut stays).await, (READ_STALL, read_stall));

        // Viable again before the grace period ends, it has what is left of
        // the read-stall timeout.
        let mut recovers = wait();
        let recovering = async {
            tokio::time::sleep(second * 10).await;
            state.send_modify(|path| path.set_viable(false));
            tokio::time::sleep(second * 2).await;
            state.send_modify(|path| path.set_viable(true));
        };
        let (failed, ()) = tokio::join!(failure(&mut recovers), recovering);
        assert_eq!(failed, (READ_STALL, read_stall));

        // So a path that comes and goes faster than the grace period does not
        // keep it alive.
        let mut flaps = wait();
        let flapping = async {
            loop {
                for viable in [false, true] {
                    state.send_modify(|path| path.set_viable(viable));
                    tokio::time::sleep(second * 2).await;
                }
            }
        };
        let (failed, _) = tokio::select! {
            failed = failure(&mut flaps) => failed,
            () = flapping => unreachable!("it flaps without end"),
        };
        assert_eq!(failed, READ_STALL);
        state.send_modify(|path| path.set_viable(true));

        // The network is found gone while the connection is not viable: one
        // grace period, whatever the connection says then.
        let mut leaves = wait();
        let leaving = async {
            state.send_modify(|path| path.set_viable(false));
            tokio::time::sleep(second).await;
            number.send_modify(|number| *number += 1);
            state.send_modify(|path| path.set_viable(true));
        };
        let (failed, ()) = tokio::join!(failure(&mut leaves), leaving);
        assert_eq!(failed, (GRACE, ErrorKind::NetworkChanged));
    }

    /// The error of an HTTP/2 connection whose I/O fails as `kind`.
    fn h2_error(kind: std::io::ErrorKind) -> h2::Error {
        use std::io::Result;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct Failing(std::io::ErrorKind);

        impl tokio::io::AsyncRead for Failing {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<Result<()>> {
                Poll::Ready(Err(self.0.into()))
            }
        }

        impl tokio::io::AsyncWrite for Failing {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<Result<usize>> {
                Poll::Ready(Err(self.0.into()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(h2::client::handshake(Failing(kind)))
            .err()
            .expect("the preface cannot be written")
    }

    #[test]
    fn a_connection_that_breaks_once_its_network_is_left_failed_for_that() {
        let (number, network) = network();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let wait =
            runtime.block_on(async { Wait::new(POOL_IDLE, Arc::default(), None, network(), None) });
        let broken = || {
            let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
            Error::with_source(ErrorKind::Protocol, reset)
        };
        assert_eq!(wait.explain(broken()).kind(), ErrorKind::Protocol);
        number.send_modify(|number| *number += 1);
        assert_eq!(wait.explain(broken()).kind(), ErrorKind::NetworkChanged);
        let invalid = Error::with_source(ErrorKind::Protocol, "an invalid header");
        assert_eq!(wait.explain(invalid).kind(), ErrorKind::Protocol);
        // hyper's chunked decoder and rustls report malformed data as the
        // first two.
        for (kind, explained) in [
            (std::io::ErrorKind::InvalidInput, ErrorKind::Protocol),
            (std::io::ErrorKind::InvalidData, ErrorKind::Protocol),
            (std::io::ErrorKind::BrokenPipe, ErrorKind::NetworkChanged),
        ] {
            let http1 = Error::with_source(ErrorKind::Protocol, std::io::Error::from(kind));
            assert_eq!(wait.explain(http1).kind(), explained, "HTTP/1.1, {kind}");
            let http2 = Error::with_source(ErrorKind::Protocol, h2_error(kind));
            assert_eq!(wait.explain(http2).kind(), explained, "HTTP/2, {kind}");
        }
        let body = Error::with_source(ErrorKind::Body, std::io::Error::other("the caller's"));
        assert_eq!(wait.explain(body).kind(), ErrorKind::Body);

        // Nor does it take a network that is left: a connection that is not
        // viable is enough, and only while it is not.
        let (state, now) = watch::channel(PathState::default());
        let path = Some(ConnectionPath::new(now));
        let wait =
            runtime.block_on(async { Wait::new(POOL_IDLE, Arc::default(), None, None, path) });
        state.send_modify(PathState::better_path);
        assert_eq!(wait.explain(broken()).kind(), ErrorKind::Protocol);
        for (viable, explained) in [
            (false, ErrorKind::NetworkChanged),
            (true, ErrorKind::Protocol),
        ] {
            state.send_modify(|path| path.set_viable(viable));
            assert_eq!(wait.explain(broken()).kind(), explained, "{viable}");
        }
    }

    // A PAC script's list, in order: a proxy that refuses the connection
    // gives way to the next proxy, and that to the origin directly.
    #[tokio::test]
    async fn a_route_that_cannot_connect_gives_way_to_the_next() {
        let pool = Pool::new(Timeouts::default(), Trust::platform(), None, false);
        let origin = answering("origin").await;
        let proxy = answering("proxy").await;
        let closed = closed_port();
        assert_eq!(
            body(
                &pool,
                routes(origin, &[Some(closed), Some(proxy.port())]),
                origin
            )
            .await,
            "proxy"
        );
        assert_eq!(
            body(&pool, routes(origin, &[Some(closed), None]), origin).await,
            "origin"
        );
    }

    /// The proxy closes its idle connection just before a request reaches it,
    /// and can no longer be connected to: the unsent request goes to the
    /// origin directly, in origin form and without the proxy's credentials.
    /// The runtime's settings fix the order, as in `client::tests`'
    /// `a_request_that_finds_its_reused_connection_closed_moves_to_a_new_one`.
    #[test]
    fn an_unsent_proxied_request_reaches_the_origin_without_the_proxy_credentials() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc::channel;

        const BOUND: Duration = Duration::from_secs(10);

        /// Reads one request head from `stream` and answers it.
        fn serve(stream: &mut TcpStream, body: &str) -> String {
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("a request head");
                head.push(byte[0]);
            }
            let length = body.len();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{body}"
            )
            .expect("answer");
            String::from_utf8(head).expect("utf-8")
        }

        let proxy = TcpListener::bind("127.0.0.1:0").expect("bind");
        let proxy_port = proxy.local_addr().expect("address").port();
        let origin = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = origin.local_addr().expect("address");
        let (close, closing) = channel();
        let (closed, wait_closed) = channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = proxy.accept().expect("the proxy's connection");
            let proxied = serve(&mut stream, "proxy");
            closing.recv_timeout(BOUND).expect("told to close");
            drop(proxy);
            // The drop returns once the client's kernel acknowledged the close.
            socket2::SockRef::from(&stream)
                .set_linger(Some(BOUND))
                .expect("linger");
            drop(stream);
            closed.send(()).expect("the test is waiting");
            let (mut stream, _) = origin.accept().expect("the origin's connection");
            (proxied, serve(&mut stream, "origin"))
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .event_interval(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let pool = Pool::new(Timeouts::default(), Trust::platform(), None, false);
            let mut routes = routes(address, &[Some(proxy_port), None]);
            if let Some(hop) = &mut routes[0].proxy {
                hop.auth = Some(HeaderValue::from_static("Basic dTpw"));
            }
            assert_eq!(body(&pool, routes.clone(), address).await, "proxy");
            // Lets the connection task see the end of the exchange.
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            close.send(()).expect("the server is waiting");
            wait_closed.recv_timeout(BOUND).expect("the proxy closed");
            crate::platform::block_until_close_is_delivered();
            tokio::spawn(async {});
            assert_eq!(body(&pool, routes, address).await, "origin");
        });
        let (proxied, direct) = server.join().expect("the server");
        let proxied = proxied.to_ascii_lowercase();
        assert!(
            proxied.contains("\r\nproxy-authorization: basic dtpw\r\n"),
            "{proxied}"
        );
        let direct = direct.to_ascii_lowercase();
        assert!(direct.starts_with("get / http/1.1\r\n"), "{direct}");
        assert!(
            direct.contains(&format!("\r\nhost: {address}\r\n")),
            "{direct}"
        );
        assert!(!direct.contains("proxy-authorization"), "{direct}");
    }

    /// An unsent request comes back as the caller made it, so a connection
    /// of any kind can take it: HTTP/2 reads the scheme and authority from
    /// the URI, and only a proxy may see its credentials.
    #[tokio::test]
    async fn an_unsent_http1_request_comes_back_as_it_was_given() {
        let auth = HeaderValue::from_static("Basic dTpw");
        let plain = Request::get("http://user:secret@example.com:8080/a?b");
        let own_headers = Request::get("http://example.com/a?b")
            .header(header::HOST, "other")
            .header(header::PROXY_AUTHORIZATION, "Basic b3du");
        for request in [plain, own_headers] {
            let request = request.body(Body::empty()).expect("request");
            for form in [Form::Origin, Form::Absolute(Some(auth.clone()))] {
                let (io, _server) = tokio::io::duplex(1024);
                let (sender, driver) = http1::handshake(TokioIo::new(io)).await.expect("handshake");
                // The connection is gone before anything is written on it.
                drop(driver);
                let mut sender = Http1Sender {
                    sender,
                    watched: super::Watched::default(),
                    form,
                    abandoned: Arc::default(),
                    upload: Arc::default(),
                    used: false,
                    idle_since: None,
                };
                let given = super::try_clone(&request).expect("an empty body");
                let error = sender.call(given).await.expect_err("nothing was sent");
                let (_, back) = unsent(error);
                let back = back.expect("the request comes back");
                assert_eq!(back.uri(), request.uri());
                assert_eq!(back.headers(), request.headers());
            }
        }
    }

    #[tokio::test]
    async fn the_last_route_that_cannot_connect_fails_the_request() {
        let pool = Pool::new(Timeouts::default(), Trust::platform(), None, false);
        let origin = answering("origin").await;
        let closed = closed_port();
        let request = Request::get(format!("http://{origin}/"))
            .body(Body::empty())
            .expect("request");
        let error = pool
            .send(routes(origin, &[Some(closed), Some(closed)]), request)
            .await
            .expect_err("no route connects");
        assert_eq!(error.kind(), ErrorKind::Connect);
    }

    /// A proxy that answers: its refusal of a `CONNECT` is its answer, as a
    /// refusal of a forwarded `http` request is, and the request does not
    /// go around it by the next route.
    #[tokio::test]
    async fn a_proxy_refusing_the_tunnel_does_not_give_way_to_the_next_route() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let refusing = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let refusing_port = refusing.local_addr().expect("address").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = refusing.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buffer = [0; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let next = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let next_port = next.local_addr().expect("address").port();
        let reached = Arc::new(AtomicBool::new(false));
        tokio::spawn({
            let reached = reached.clone();
            async move {
                while next.accept().await.is_ok() {
                    reached.store(true, Ordering::SeqCst);
                }
            }
        });
        let pool = Pool::new(Timeouts::default(), Trust::platform(), None, false);
        let routes = [Some(refusing_port), Some(next_port)]
            .into_iter()
            .map(|port| Dst {
                tls: true,
                host: "example.com".into(),
                port: 443,
                proxy: port.map(|port| Hop {
                    host: "127.0.0.1".into(),
                    port,
                    auth: None,
                }),
                pinned: None,
                stay: None,
                gives_way: false,
            })
            .collect();
        let request = Request::get("https://example.com/")
            .body(Body::empty())
            .expect("request");
        let error = pool
            .send(routes, request)
            .await
            .expect_err("the proxy refused the tunnel");
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert!(!fails_over(&error));
        assert!(!reached.load(Ordering::SeqCst));
    }

    #[test]
    fn only_a_failure_to_connect_fails_over() {
        assert!(fails_over(&Error::new(ErrorKind::Connect)));
        assert!(fails_over(&Error::new(ErrorKind::Timeout(
            TimeoutKind::Connect
        ))));
        assert!(!fails_over(&Error::new(ErrorKind::Tls)));
        assert!(!fails_over(&Error::new(ErrorKind::ProxyAuthRequired)));
        assert!(!fails_over(&Error::new(ErrorKind::Timeout(
            TimeoutKind::Tls
        ))));
        assert!(!fails_over(&Error::with_source(
            ErrorKind::Connect,
            Refused(http::StatusCode::FORBIDDEN)
        )));
    }

    #[test]
    fn a_proxy_gets_the_absolute_uri_without_userinfo_and_its_credentials() {
        let auth = HeaderValue::from_static("Basic dTpw");
        let request = absolute_form(
            Request::get("http://user:secret@example.com:8080/a?b")
                .body(Body::empty())
                .expect("request"),
            Some(&auth),
        );
        assert_eq!(request.uri(), "http://example.com:8080/a?b");
        assert_eq!(request.headers()[header::HOST], "example.com:8080");
        assert_eq!(request.headers()[header::PROXY_AUTHORIZATION], "Basic dTpw");

        let request = absolute_form(
            Request::get("http://example.com/")
                .header(header::PROXY_AUTHORIZATION, "Basic b3du")
                .body(Body::empty())
                .expect("request"),
            Some(&auth),
        );
        assert_eq!(request.uri(), "http://example.com/");
        assert_eq!(request.headers()[header::PROXY_AUTHORIZATION], "Basic b3du");

        let request = absolute_form(
            Request::get("http://example.com/")
                .body(Body::empty())
                .expect("request"),
            None,
        );
        assert!(!request.headers().contains_key(header::PROXY_AUTHORIZATION));
    }

    /// What is known about a network, in milliseconds and bytes per second.
    fn quality(rtt: u64, throughput: u64) -> NetworkQuality {
        NetworkQuality::new()
            .with_rtt(Duration::from_millis(rtt))
            .with_throughput(throughput)
    }

    #[test]
    fn a_window_holds_twice_what_is_under_way_and_never_less_than_hypers() {
        let window = |rtt, throughput| {
            Sizing::of(&quality(rtt, throughput), CostClass::Metered).stream_window
        };
        // 300 ms at 7 MB/s has 2.1 MB under way.
        assert_eq!(window(300, 7_000_000), Some(4_200_000));
        // A window of 2 MiB was the limit here, so the next one is larger.
        assert_eq!(window(1000, 2 << 20), Some(4 << 20));
        assert_eq!(window(1000, 1 << 20), None);
        assert_eq!(window(20, 1_000_000), None);
        assert_eq!(window(1000, 1 << 30), Some(16 << 20));
        assert_eq!(window(u64::MAX, u64::MAX), Some(16 << 20));
        // Neither alone says what is under way.
        assert_eq!(window(300, 0), None);
        assert_eq!(window(0, 7_000_000), None);
    }

    #[test]
    fn only_a_network_known_to_cost_nothing_has_its_connections_asked() {
        let timeout = |rtt, cost| Sizing::of(&quality(rtt, 0), cost).pong_timeout;
        let seconds = |seconds| Some(Duration::from_secs(seconds));
        assert_eq!(timeout(200, CostClass::Unmetered), seconds(7));
        assert_eq!(timeout(5000, CostClass::Unmetered), seconds(15));
        assert_eq!(timeout(u64::MAX, CostClass::Unmetered), seconds(15));
        assert_eq!(timeout(0, CostClass::Unmetered), None);
        for cost in [
            CostClass::Metered,
            CostClass::Constrained,
            CostClass::Unknown,
        ] {
            assert_eq!(timeout(200, cost), None, "{cost:?}");
        }
    }

    #[test]
    fn a_network_that_is_over_or_unknown_sizes_nothing() {
        let id = NetworkId::from_key(&"192.0.2.1");
        let facts = NetworkFacts {
            network: Some(id),
            metering: Metering::Unmetered,
            ..NetworkFacts::UNKNOWN
        };
        let estimator = Estimator::on(move || Some(id));
        estimator.seed(id, &quality(300, 7_000_000));
        let (number, network) = network();
        let stay = network().expect("a stay");
        let on = |facts| Sizing::on(facts, &estimator, &stay);

        let sized = Sizing {
            stream_window: Some(4_200_000),
            pong_timeout: Some(Duration::from_secs(8)),
        };
        assert_eq!(on(Some(facts.clone())), sized);
        assert_eq!(on(None), Sizing::default());
        assert_eq!(on(Some(NetworkFacts::UNKNOWN)), Sizing::default());
        // The device moved after the facts were read, or before.
        number.send(1).expect("the stay watches");
        assert_eq!(on(Some(facts)), Sizing::default());
    }

    /// What a server is told when a connection opens: the stream window and
    /// the connection's.
    async fn windows(sizing: Sizing) -> (u32, u32) {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (_sender, driver) = sizing
            .builder()
            .handshake::<_, Body>(TokioIo::new(client))
            .await
            .expect("handshake");
        tokio::spawn(driver);
        let mut preface = [0; 24];
        server.read_exact(&mut preface).await.expect("the preface");
        let mut stream = None;
        loop {
            let mut head = [0; 9];
            server.read_exact(&mut head).await.expect("a frame");
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut payload = vec![0; usize::try_from(length).expect("it fits")];
            server.read_exact(&mut payload).await.expect("its payload");
            let last = payload.last_chunk().copied().map(u32::from_be_bytes);
            match head[3] {
                // SETTINGS, of which 4 is the initial window size.
                4 => {
                    stream = payload
                        .as_chunks::<6>()
                        .0
                        .iter()
                        .find(|setting| setting[..2] == [0, 4])
                        .and_then(|setting| setting.last_chunk().copied())
                        .map(u32::from_be_bytes);
                }
                // WINDOW_UPDATE, over the 65,535 bytes a connection has.
                8 => {
                    let connection = last.expect("an increment") + 65_535;
                    return (stream.expect("a stream window"), connection);
                }
                other => panic!("a frame of type {other}"),
            }
        }
    }

    #[tokio::test]
    async fn a_server_is_told_the_windows_of_its_connection() {
        const MIB: u32 = 1 << 20;
        // hyper's own, which `STREAM_WINDOW` and `CONNECTION_MARGIN` repeat.
        assert_eq!(windows(Sizing::default()).await, (2 * MIB, 5 * MIB));
        let sizing = Sizing {
            stream_window: Some(8 * MIB),
            pong_timeout: None,
        };
        assert_eq!(windows(sizing).await, (8 * MIB, 11 * MIB));
    }

    /// Sends a request to a server that does not answer it, on a connection
    /// asked for a sign of life within 5 seconds, and returns how it ended
    /// and when, if it did within a minute. With `idle`, the server answers
    /// one request first, and the connection is idle for that long after it.
    async fn unanswered(
        client: tokio::io::DuplexStream,
        idle: Option<Duration>,
    ) -> Option<(BoxError, Duration)> {
        let sizing = Sizing {
            stream_window: None,
            pong_timeout: Some(Duration::from_secs(5)),
        };
        let (mut sender, driver) = sizing
            .builder()
            .handshake::<_, Body>(TokioIo::new(client))
            .await
            .expect("handshake");
        tokio::spawn(driver);
        let request = || {
            Request::get("https://example.com/")
                .body(Body::empty())
                .expect("request")
        };
        if let Some(idle) = idle {
            drop(sender.send_request(request()).await.expect("an answer"));
            tokio::time::sleep(idle).await;
        }
        let start = tokio::time::Instant::now();
        let sent = tokio::time::timeout(Duration::from_mins(1), sender.send_request(request()));
        let error = sent.await.ok()?.expect_err("no answer comes");
        assert!(sender.is_closed());
        Some((error.into(), start.elapsed()))
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_gives_no_sign_of_life_is_closed() {
        let (client, _server) = tokio::io::duplex(64 * 1024);
        let (error, after) = unanswered(client, None).await.expect("the request ends");
        let expected = PING_AFTER + Duration::from_secs(5);
        assert!(
            (expected..expected + Duration::from_secs(1)).contains(&after),
            "{after:?}"
        );
        // A retry policy may send the request again.
        let error = Error::with_source(ErrorKind::Protocol, error);
        assert!(super::broke(&error), "{error:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_a_connection_was_idle_counts_as_silence() {
        for (idle, expected) in [(4, 11), (60, 5)] {
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(|_: Request<hyper::body::Incoming>| {
                    ready(Ok::<_, Error>(http::Response::new(Body::empty())))
                });
                let serving = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server), service);
                tokio::pin!(serving);
                // It answers the first request, then says nothing more but
                // leaves the connection open.
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut serving).await;
                std::future::pending::<()>().await;
            });
            let ended = unanswered(client, Some(Duration::from_secs(idle))).await;
            let (_, after) = ended.expect("the request ends");
            let expected = Duration::from_secs(expected);
            assert!(
                (expected..expected + Duration::from_secs(1)).contains(&after),
                "{after:?} after {idle} s idle"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_on_a_live_connection_is_waited_for() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let service = hyper::service::service_fn(|_: Request<hyper::body::Incoming>| {
                std::future::pending::<Result<http::Response<Body>, Error>>()
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service)
                .await;
        });
        assert!(unanswered(client, None).await.is_none());
    }

    /// RFC 9113 §8.3.1: `:authority` never holds user information.
    #[tokio::test]
    async fn http2_sends_the_authority_without_userinfo() {
        use hyper::service::service_fn;

        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
                http::Response::builder()
                    .header(header::LOCATION, request.uri().to_string())
                    .body(Body::empty())
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service)
                .await;
        });
        let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .expect("handshake");
        tokio::spawn(driver);
        let sender = Http2Sender {
            sender,
            watched: super::Watched::default(),
            reused: false,
            progress: Arc::default(),
            stalled: Arc::default(),
        };
        for (uri, sent) in [
            (
                "https://user:secret@example.com:8443/a?b",
                "https://example.com:8443/a?b",
            ),
            ("https://user@[::1]", "https://[::1]/"),
            ("https://example.com/a", "https://example.com/a"),
        ] {
            let request = Request::get(uri).body(Body::empty()).expect("request");
            let response = sender.clone().call(request).await.expect("a response");
            assert_eq!(response.headers()[header::LOCATION], sent);
        }
    }

    #[test]
    fn a_uri_without_an_http_origin_cannot_connect() {
        for uri in [
            "/relative",
            "ftp://example.com/",
            "http://[user:secret@host]/",
        ] {
            let error = Dst::from_uri(&uri.parse().expect("uri")).expect_err(uri);
            assert_eq!(error.kind(), ErrorKind::Connect);
        }
    }

    #[test]
    fn an_invalid_port_cannot_connect_and_an_empty_one_is_the_default() {
        for uri in [
            "http://example.com:99999/",
            "https://example.com:65536/",
            "http://example.com:http/",
            "http://example.com:+80/",
            "http://user:80@example.com:99999/",
            "http://[::1]:99999/",
            "http://[::1]8080/",
        ] {
            let error = Dst::from_uri(&uri.parse().expect("uri")).expect_err(uri);
            assert_eq!(error.kind(), ErrorKind::Connect, "{uri}");
        }
        for (uri, port) in [
            ("http://example.com:/", 80),
            ("https://[::1]:/", 443),
            ("https://user:99999@example.com/", 443),
            ("http://user:secret@example.com:65535/", 65535),
        ] {
            let dst = Dst::from_uri(&uri.parse().expect("uri")).expect(uri);
            assert_eq!(dst.port, port, "{uri}");
        }
    }

    #[test]
    fn http1_sends_the_path_and_the_host_without_a_default_port() {
        let request = Request::get("http://example.com:80/a?b=c")
            .body(Body::empty())
            .expect("request");
        let request = origin_form(request);
        assert_eq!(request.uri(), "/a?b=c");
        assert_eq!(request.headers()[header::HOST], "example.com");

        let request = Request::get("https://example.com:8443")
            .header(header::HOST, "other")
            .body(Body::empty())
            .expect("request");
        let request = origin_form(request);
        assert_eq!(request.uri(), "/");
        assert_eq!(request.headers()[header::HOST], "other");

        let request = origin_form(
            Request::get("https://[::1]:8443/")
                .body(Body::empty())
                .expect("request"),
        );
        assert_eq!(request.headers()[header::HOST], "[::1]:8443");
    }
}
