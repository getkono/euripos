//! The client and its builder.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Request, Response, Uri, header};
use hyper::body::Incoming;
use tokio::time::Instant;

use crate::body::Failure;
use crate::cookies::Jar;
use crate::decompress;
use crate::marker::NotUnwindSafe;
use crate::monitor::{NetworkFactsWatcher, NetworkMonitor};
use crate::platform::Racing;
use crate::pool::{Dst, Lease, Pins, Pool, Sent, without_userinfo};
use crate::retry::{Attempts, Policy};
use crate::timeout::{Timeouts, deadline, until};
use crate::tls::{self, Trust};
use crate::{Body, Certificate, Error, ErrorKind, Identity, NetworkFacts, TimeoutKind};
use crate::{NetworkId, NetworkQuality, Proxy, proxy, redirect};

/// An HTTP client.
///
/// Build one with [`Client::new`] for the defaults or [`Client::builder`] to
/// change a setting. A `Client` is cheap to clone and is meant to be shared:
/// clones use the same connections.
#[derive(Clone)]
pub struct Client {
    timeouts: Timeouts,
    max_redirects: u32,
    /// The retry policy, when the client retries.
    retry: Option<Arc<Policy>>,
    /// The cookie store, when the client keeps one.
    cookies: Option<Arc<Jar>>,
    default_headers: Arc<DefaultHeaders>,
    proxy: Arc<proxy::Setting>,
    pins: Arc<Pins>,
    pool: Arc<Pool>,
    _unwind: NotUnwindSafe,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("timeouts", &self.timeouts)
            .field("max_redirects", &self.max_redirects)
            .field(
                "max_retries",
                &self.retry.as_ref().map_or(0, |retry| retry.max()),
            )
            .field("cookie_store", &self.cookies.is_some())
            .field("default_headers", &self.default_headers)
            .field("proxy", &self.proxy)
            .field("pins", &self.pins)
            .finish_non_exhaustive()
    }
}

/// The headers of every request that does not set its own. `Debug` prints
/// their names only: a value may be a credential.
#[derive(Default)]
struct DefaultHeaders(HeaderMap);

impl DefaultHeaders {
    /// Adds to `headers`, a request's own, each default whose name it lacks,
    /// with all its values.
    fn apply(&self, headers: &mut HeaderMap) {
        for name in self.0.keys() {
            if !headers.contains_key(name) {
                for value in self.0.get_all(name) {
                    headers.append(name, value.clone());
                }
            }
        }
    }
}

impl fmt::Debug for DefaultHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Client {
    /// A client with the default timeouts.
    #[must_use]
    pub fn new() -> Self {
        ClientBuilder::new().build()
    }

    /// A builder that starts from the default timeouts.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Send `request` and resolve to the response once its head has arrived.
    ///
    /// The request URI is absolute, `http` or `https`. An `https` request
    /// negotiates HTTP/2 or HTTP/1.1 by ALPN; an `http` request uses
    /// HTTP/1.1. A body that knows its media type, such as
    /// [`Body::from_json`], sets `Content-Type` unless the request already
    /// has one. The headers of [`ClientBuilder::default_headers`] are added
    /// where the request has none of the same name. Redirects are followed as
    /// [`ClientBuilder::max_redirects`] describes, and the response is the
    /// last one in the chain; the [`ResponseInfo`] in its extensions names the
    /// URL it is from. A request that fails is sent again only as
    /// [`ClientBuilder::max_retries`] describes. With the `gzip`, `brotli` or
    /// `zstd` feature on, a request without `Accept-Encoding` or `Range` asks for those
    /// codings, and a response in one of them is decoded as it is read, its
    /// `Content-Encoding` and `Content-Length` removed; a request that sets
    /// `Accept-Encoding` gets the response as sent. The response body
    /// streams as it is read, under
    /// the same total and read-stall timeouts. The returned future owns
    /// everything it needs, so it can be spawned.
    ///
    /// The first request in a process starts watching the network. When the
    /// device moves to another network, or loses the one it is on, later
    /// requests use new connections, and one in flight fails as
    /// [`ErrorKind::NetworkChanged`](crate::ErrorKind::NetworkChanged) once
    /// it has gone three seconds without progress. A connection to this host
    /// itself is not affected.
    ///
    /// # Errors
    ///
    /// Resolves to an [`Error`] whose [`kind`](Error::kind) says whether the
    /// connection, the TLS handshake, a timeout, the protocol, a network
    /// change, the request body or too many redirects failed the request,
    /// that the proxy refused its credentials, or that it was cancelled. A
    /// URI with no `http` or `https` origin or with a port that is not a
    /// number from 0 to 65535, or a proxy in the environment that names no
    /// `http` proxy, fails as
    /// [`ErrorKind::Connect`](crate::ErrorKind::Connect).
    ///
    /// # Panics
    ///
    /// The returned future panics when polled outside a tokio runtime.
    pub fn send<B>(
        &self,
        request: Request<B>,
    ) -> impl Future<Output = Result<Response<Body>, Error>> + Send + 'static
    where
        B: Into<Body>,
    {
        let mut request = request.map(Into::into);
        if let Some(content_type) = request.body_mut().take_content_type()
            && !request.headers().contains_key(header::CONTENT_TYPE)
        {
            request
                .headers_mut()
                .insert(header::CONTENT_TYPE, content_type);
        }
        // Once, before the first hop: a default a redirect strips must not
        // come back on the next.
        self.default_headers.apply(request.headers_mut());
        self.clone().execute(request)
    }

    /// Sends `request`, following redirects, under one total timeout.
    async fn execute(self, request: Request<Body>) -> Result<Response<Body>, Error> {
        let total = deadline(self.timeouts.total);
        let read_stall = self.timeouts.read_stall;
        let (parts, mut body) = request.into_parts();
        let http::request::Parts {
            mut method,
            mut uri,
            version,
            mut headers,
            mut extensions,
            ..
        } = parts;
        let mut attempts = Attempts::new(self.retry.clone(), &extensions, total);
        // The client asks for the codings it decodes, unless the caller
        // chose its own or asks for a range, whose bytes are of the
        // encoded body (RFC 9110 §14.1.1).
        let accept_encoding = if headers.contains_key(header::ACCEPT_ENCODING)
            || headers.contains_key(header::RANGE)
        {
            None
        } else {
            decompress::accept_encoding()
        };
        let mut redirects = 0;
        let response = loop {
            let may_retry = attempts.may_retry(&method);
            // A body is copied only while a redirect or a retry could need it
            // again.
            let mut replay = if may_retry || self.max_redirects > redirects {
                body.try_clone()
            } else {
                None
            };
            let mut request = Request::new(body);
            *request.method_mut() = method.clone();
            *request.uri_mut() = uri.clone();
            *request.version_mut() = version;
            *request.headers_mut() = headers.clone();
            request.extensions_mut().clone_from(&extensions);
            if let Some(jar) = &self.cookies
                && !headers.contains_key(header::COOKIE)
                && let Some(cookie) = jar.header(&uri)
            {
                request.headers_mut().insert(header::COOKIE, cookie);
            }
            if let Some(accept_encoding) = &accept_encoding {
                request
                    .headers_mut()
                    .insert(header::ACCEPT_ENCODING, accept_encoding.clone());
            }
            let dst = Dst::from_uri(&uri)?;
            let sent = until(total, TimeoutKind::Total, self.exchange(&dst, request)).await;
            // A response with no body gives its connection back here, so a
            // retry can use it.
            let sent = sent.map(|(mut response, lease)| {
                ResponseInfo::add_to(&mut response, &uri, lease.remote_addr());
                response.map(|incoming| Body::streaming(incoming, lease, read_stall, total))
            });
            if let Ok(response) = &sent
                && let Some(jar) = &self.cookies
            {
                jar.store(&uri, response.headers().get_all(header::SET_COOKIE));
            }
            if may_retry
                && let Some(replay) = &mut replay
                && let Some(wait) = attempts.retry(sent.as_ref(), Instant::now())
            {
                // The connection is not held through the wait. One with a
                // body still to read is closed.
                drop(sent);
                tokio::time::sleep(wait).await;
                body = std::mem::take(replay);
                continue;
            }
            let response = sent?;
            if self.max_redirects == 0 {
                break response;
            }
            let Some(next) = redirect::follow(
                response.status(),
                response.headers().get(header::LOCATION),
                &method,
                &uri,
            ) else {
                break response;
            };
            if redirects == self.max_redirects {
                return Err(Error::new(ErrorKind::Redirect));
            }
            body = if next.keep_body {
                // A body that cannot be sent again ends the chain here.
                let Some(replay) = replay else {
                    break response;
                };
                replay
            } else {
                Body::empty()
            };
            redirects += 1;
            // They are the caller's for the request it built. `attempts` keeps
            // the `Idempotent` mark, which holds for the whole chain.
            extensions.clear();
            redirect::strip(&mut headers, &uri, &next.uri, next.keep_body);
            method = next.method;
            uri = next.uri;
        };
        Ok(if accept_encoding.is_some() {
            decompress::decode(response, &method)
        } else {
            response
        })
    }

    /// Sends `request` to `dst` once, by the routes that are current when it
    /// can be sent, and resolves to the response head.
    ///
    /// The platform may take a while to say which proxy to use (a PAC script
    /// to fetch and run), so the caller bounds this too.
    async fn exchange(
        &self,
        dst: &Dst,
        mut request: Request<Body>,
    ) -> Result<(Response<Incoming>, Lease), Error> {
        let failure = Failure::default();
        request = request.map(|body| body.reporting(&failure));
        loop {
            let stay = self.pool.stay();
            let routes = dst.clone().routes(&self.proxy, &self.pins, stay).await?;
            let sent = self.pool.send(routes, request).await;
            match sent.map_err(|error| failure.take().unwrap_or(error))? {
                Sent::Answered(response, lease) => return Ok((response, lease)),
                Sent::Moved(unsent) => request = unsent,
            }
        }
    }

    /// Tell the client that the app is about to be suspended: that it went to
    /// the background, where the system may freeze it and close its
    /// connections.
    ///
    /// Idle connections are closed, and until [`resume`](Self::resume) none is
    /// kept: with no request in flight, the client has no connection and no
    /// timer. This returns at once and needs no runtime, but the connections
    /// close on the runtime their requests were sent on, so let it run a
    /// moment before the process is frozen. Clones share one state: suspending
    /// one suspends all. On a client that is already suspended this does
    /// nothing, and suspends do not add up: one `resume` ends them.
    ///
    /// Requests are not stopped:
    ///
    /// - One in flight, its response body included, goes on under the client's
    ///   timeouts, and its connection closes when it ends. To end it sooner,
    ///   drop its future or its body.
    /// - One sent while suspended is sent as usual, on a new connection or one
    ///   that another request sent since then is using.
    ///
    /// Call this when the app enters the background: when an iOS app has
    /// entered the background, or no activity of an Android app is started any
    /// longer. An app that is never suspended, on a server for example, need
    /// not call it.
    ///
    /// ```no_run
    /// use euripos::Client;
    ///
    /// /// What the app's own platform layer calls.
    /// fn on_visibility_change(client: &Client, visible: bool) {
    ///     if visible {
    ///         client.resume();
    ///     } else {
    ///         client.suspend();
    ///     }
    /// }
    /// ```
    pub fn suspend(&self) {
        self.pool.set_suspended(true);
    }

    /// Tell the client that the app is running again after
    /// [`suspend`](Self::suspend).
    ///
    /// Later requests use new connections, never one made before this call: it
    /// may have died while the app was frozen, with nothing to say so. A
    /// request that is still in flight goes on, on the connection it has; if
    /// that one died, the request fails when the system reports it or a
    /// timeout ends it.
    ///
    /// Call this before the app sends its first request in the foreground. It
    /// opens no connection. On a client that is not suspended it does nothing,
    /// and its connections are kept.
    pub fn resume(&self) {
        self.pool.set_suspended(false);
    }

    /// What the platform reports about the network the client is using now.
    ///
    /// A fact the platform does not report is `Unknown`. The first call in a
    /// process waits for the first reading of the network, for up to half a
    /// second; later calls return at once. Where the thread must not block,
    /// such as an app's main thread, await the first facts of
    /// [`watch_network_facts`](Self::watch_network_facts) instead.
    #[must_use]
    pub fn network_facts(&self) -> NetworkFacts {
        NetworkMonitor::global().map_or(NetworkFacts::UNKNOWN, NetworkMonitor::facts)
    }

    /// Follow what the platform reports about the network: the facts now, and
    /// then each change to them.
    ///
    /// Returns at once: the wait for the first reading of the network is in
    /// [`NetworkFactsWatcher::next`]. What to do about a change is the
    /// caller's decision; this one holds its bulk transfers while the network
    /// is not known to be unmetered:
    ///
    /// ```no_run
    /// use euripos::{Client, Metering};
    ///
    /// # async fn run(client: Client) {
    /// let mut watcher = client.watch_network_facts();
    /// while let Some(facts) = watcher.next().await {
    ///     match facts.metering() {
    ///         Metering::Unmetered => println!("start the held transfers"),
    ///         _ => println!("hold them, and stop the running ones"),
    ///     }
    /// }
    /// # }
    /// ```
    pub fn watch_network_facts(&self) -> NetworkFactsWatcher {
        NetworkMonitor::watch()
    }

    /// What this client has measured on `network`, which
    /// [`NetworkFacts::network`] names.
    ///
    /// The client measures its own requests as it sends them, and sends none
    /// to measure. Recent measurements count for more. It remembers the last
    /// 16 networks it was on, for as long as it and its clones, which share
    /// what they measure, live. An estimate it has no measurement for is
    /// `None`; it has none of a network it was not on, nor from connections
    /// to this host itself. Nothing the client does depends on what it
    /// measured.
    ///
    /// Returns at once and needs no runtime.
    #[must_use]
    pub fn network_quality(&self, network: NetworkId) -> NetworkQuality {
        self.pool.estimator().quality(network)
    }

    /// Give the client what is known about `network` from before, such as in
    /// an earlier run of the app, until it has measured the network itself.
    ///
    /// Each estimate in `prior` counts as one measurement made now, and an
    /// estimate the client already has is kept. The client stores nothing
    /// outside its memory: an app that wants its estimates to last saves them
    /// itself. A [`NetworkId`] means nothing to another process, so the app
    /// saves them under a name of its own for the network. This one uses the
    /// kind of interface:
    ///
    /// ```no_run
    /// use std::collections::HashMap;
    ///
    /// use euripos::{Client, NetworkQuality};
    ///
    /// /// When the app starts, and when the network changes.
    /// fn restore(client: &Client, saved: &HashMap<String, NetworkQuality>) {
    ///     let facts = client.network_facts();
    ///     let name = format!("{:?}", facts.interface());
    ///     if let (Some(network), Some(prior)) = (facts.network(), saved.get(&name)) {
    ///         client.seed_network_quality(network, prior);
    ///     }
    /// }
    ///
    /// /// When the app goes to the background.
    /// fn save(client: &Client, saved: &mut HashMap<String, NetworkQuality>) {
    ///     let facts = client.network_facts();
    ///     if let Some(network) = facts.network() {
    ///         let name = format!("{:?}", facts.interface());
    ///         saved.insert(name, client.network_quality(network));
    ///     }
    /// }
    /// ```
    pub fn seed_network_quality(&self, network: NetworkId, prior: &NetworkQuality) {
        self.pool.estimator().seed(network, prior);
    }
}

/// Which URL a response is from, and which address answered.
///
/// [`Client::send`] adds it to the extensions of every response.
///
/// ```no_run
/// use euripos::http::Request;
/// use euripos::{Client, ResponseInfo};
///
/// # async fn run(client: Client) -> Result<(), Box<dyn std::error::Error>> {
/// let request = Request::get("https://example.com/latest").body(())?;
/// let response = client.send(request).await?;
/// if let Some(info) = response.extensions().get::<ResponseInfo>() {
///     println!("{} answered from {:?}", info.uri(), info.remote_addr());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResponseInfo {
    uri: Uri,
    remote_addr: Option<SocketAddr>,
}

impl ResponseInfo {
    /// Tells `response` that it is from `uri` and `remote_addr`.
    fn add_to<B>(response: &mut Response<B>, uri: &Uri, remote_addr: Option<SocketAddr>) {
        response.extensions_mut().insert(Self {
            uri: without_userinfo(uri).unwrap_or_else(|| uri.clone()),
            remote_addr,
        });
    }

    /// The URL that answered: the one the last redirect the client followed
    /// led to, or else the request's.
    ///
    /// It has no user information (`user:password@`), and no fragment. Its
    /// query is as it was sent, and may hold a secret, which `Debug` prints
    /// too.
    #[must_use]
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// The address and port of the server the response came from.
    ///
    /// `None` where it is unknown: the response came through a proxy, which
    /// alone knows the server's address, or the platform did not report it.
    /// The zone of a link-local IPv6 address may be missing.
    #[must_use]
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a [`Client`].
///
/// The settings are the four timeouts, how many redirects to follow, how
/// many times to retry, whether to keep cookies, the headers and the
/// `User-Agent` every request carries, the proxy, the root certificates to
/// trust, the certificate to present, the addresses of hosts not to look up,
/// whether to race connection attempts, and whether to set HTTP/2 connections
/// up for the network. Each timeout is finite: it can be
/// changed but not turned off. The defaults are 10 seconds to connect, 10
/// seconds for the TLS handshake, 30 seconds for the whole request, 30
/// seconds for a read that receives nothing, 10 redirects, no retry, no
/// cookie store, no headers and no `User-Agent`, the platform's proxy, the
/// platform's root certificates, no client certificate, every host looked
/// up, no racing, and every HTTP/2 connection set up alike.
#[derive(Debug)]
#[must_use]
pub struct ClientBuilder {
    timeouts: Timeouts,
    max_redirects: u32,
    max_retries: u32,
    cookie_store: bool,
    default_headers: DefaultHeaders,
    proxy: proxy::Setting,
    pins: Pins,
    tls: tls::Settings,
    happy_eyeballs: bool,
    adaptive_http2: bool,
}

impl ClientBuilder {
    /// A builder that starts from the default settings.
    pub fn new() -> Self {
        Self {
            timeouts: Timeouts::default(),
            max_redirects: redirect::DEFAULT_MAX_REDIRECTS,
            max_retries: 0,
            cookie_store: false,
            default_headers: DefaultHeaders::default(),
            proxy: proxy::Setting::default(),
            pins: Pins::default(),
            tls: tls::Settings::default(),
            happy_eyeballs: false,
            adaptive_http2: false,
        }
    }

    /// Trust `roots` as well as the platform's root certificates.
    ///
    /// Use it to reach a server whose certificate a private CA issued. A
    /// certificate one of `roots` issued is still checked for its name and
    /// dates. This and
    /// [`only_root_certificates`](Self::only_root_certificates) replace each
    /// other and themselves: the last call wins.
    ///
    /// Android has no way to add a root to its own check. There, the client
    /// itself checks against `roots` a certificate the platform does not
    /// trust. The platform does not say why it does not, so the certificate
    /// pins of the app's network security configuration and Android's
    /// Certificate Transparency rules do not bind a certificate one of
    /// `roots` vouches for. An app that has not given `ndk-context` its
    /// `Context` fails every `https` request, as it does without this
    /// setting.
    pub fn extra_root_certificates(mut self, roots: impl IntoIterator<Item = Certificate>) -> Self {
        self.tls.roots = tls::Roots::Platform(roots.into_iter().collect());
        self
    }

    /// Trust `roots` and nothing else, in place of the platform's root
    /// certificates.
    ///
    /// The platform takes no part in checking a server's certificate then,
    /// so its other rules, such as revocation, do not apply. With no `roots`,
    /// no server is trusted and every `https` request fails as
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls).
    pub fn only_root_certificates(mut self, roots: impl IntoIterator<Item = Certificate>) -> Self {
        self.tls.roots = tls::Roots::Only(roots.into_iter().collect());
        self
    }

    /// Present `identity` to a server that asks for a client certificate
    /// (mutual TLS). Without it, such a server is told there is none.
    ///
    /// Any server the client connects to may ask, one a redirect leads to
    /// included, and learns who the certificate names. Use a client of its
    /// own for the servers that need it.
    ///
    /// A server that refuses the certificate, or the want of one, fails the
    /// request. Over TLS 1.2 it does so within the handshake, as
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls). Over TLS 1.3 the handshake
    /// has ended for the client by then, so the connection breaks under the
    /// request, as [`ErrorKind::Protocol`](crate::ErrorKind::Protocol).
    pub fn identity(mut self, identity: Identity) -> Self {
        self.tls.identity = Some(identity);
        self
    }

    /// Send every request through `proxy`, in place of the platform's proxy.
    ///
    /// Without this or [`no_proxy`](Self::no_proxy), each request goes
    /// through the proxy the platform is configured with when it is sent. On
    /// Linux that is the environment: `https_proxy` or `http_proxy` by the
    /// request's scheme, then `all_proxy`, each lowercase or uppercase,
    /// except for the hosts `no_proxy` names; a value without a scheme is an
    /// `http` proxy, and one with another scheme fails the request as
    /// [`ErrorKind::Connect`](crate::ErrorKind::Connect) rather than send it
    /// around the proxy. On Android it is the default network's proxy, on
    /// Windows the `WinHTTP` settings with their PAC script or WPAD, and on
    /// macOS and iOS the system proxy settings with their PAC script. Where
    /// a PAC script lists several proxies, a request that cannot connect
    /// through one moves on to the next.
    pub fn proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = proxy::Setting::Fixed(proxy);
        self
    }

    /// Send every request to its origin, whatever proxy the platform is
    /// configured with.
    pub fn no_proxy(mut self) -> Self {
        self.proxy = proxy::Setting::Direct;
        self
    }

    /// Connect to `addresses` for `host`, in place of looking the name up.
    ///
    /// Use it to reach a server by a name that does not lead to it, in a test
    /// or before a DNS change. Only where the client connects changes: the
    /// `Host` header, the name the server's certificate is checked for, and
    /// cookies are still those of `host`.
    ///
    /// ```
    /// use euripos::Client;
    ///
    /// let client = Client::builder()
    ///     .no_proxy()
    ///     .resolve("api.example.com", [([192, 0, 2, 10], 0).into()])
    ///     .build();
    /// ```
    ///
    /// - **Host.** Its case, and a dot at its end, make no difference. It
    ///   covers that name alone, not its subdomains. An internationalized name
    ///   is given as in the URI, in its `xn--` form. An IP address is not
    ///   looked up, so this does nothing for one.
    /// - **Port.** With port 0, an address is connected to on the URI's port.
    ///   Another port is used where the URI's is the default of its scheme;
    ///   any other port in the URI wins over it.
    /// - **Several addresses** are tried in the order given, each once the one
    ///   before has failed or, with
    ///   [`happy_eyeballs`](Self::happy_eyeballs), 250 milliseconds after it.
    ///   The name is not looked up when all of them fail, nor are its HTTPS
    ///   records asked for.
    /// - **No address** fails each request to `host` as
    ///   [`ErrorKind::Connect`](crate::ErrorKind::Connect).
    ///
    /// It holds for every connection to `host`, one a redirect leads to
    /// included. A request that goes through a proxy connects to the proxy,
    /// which looks `host` up itself, so there this applies to the proxy's own
    /// name and not to `host`. The platform may have a proxy configured: with
    /// [`no_proxy`](Self::no_proxy) none is used.
    ///
    /// Called again for the same `host`, this replaces its addresses.
    pub fn resolve(mut self, host: &str, addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.pins.insert(host, addresses);
        self
    }

    /// Whether the client keeps the cookies servers set and sends them
    /// back (RFC 6265). Defaults to `false`: no cookie is stored or sent
    /// unless the request sets `Cookie` itself.
    ///
    /// The store lives as long as the client and its clones, which share
    /// it, and is held in memory only. A request that sets its own `Cookie`
    /// header is sent with that header alone. Domains are checked as
    /// RFC 6265 §5.3 describes, but without the public suffix list: a
    /// cookie for a single-label domain such as `com` is refused, while one
    /// for a multi-label public suffix such as `co.uk` is not.
    pub fn cookie_store(mut self, enabled: bool) -> Self {
        self.cookie_store = enabled;
        self
    }

    /// Send `headers` with every request that does not set its own. Defaults
    /// to none.
    ///
    /// A default is treated as if the request had set it, except that:
    ///
    /// - a request that sets a header of the same name is sent with its own
    ///   values alone, and a body that knows its media type overrides a
    ///   default `Content-Type`;
    /// - no default is sent to a proxy in the `CONNECT` that opens a tunnel.
    ///
    /// Called again, this replaces the defaults that `headers` names and keeps
    /// the others.
    ///
    /// Defaults go to every origin a request names, so use a client whose
    /// defaults hold a credential for that credential's origin only. A
    /// redirect to another origin drops the headers
    /// [`max_redirects`](Self::max_redirects) lists. For a credential in a
    /// header of another name, mark its value
    /// [sensitive](HeaderValue::set_sensitive), and it is dropped too:
    ///
    /// ```
    /// use euripos::Client;
    /// use euripos::http::{HeaderMap, HeaderValue};
    ///
    /// let mut key = HeaderValue::from_static("secret");
    /// key.set_sensitive(true);
    /// let mut headers = HeaderMap::new();
    /// headers.insert("x-api-key", key);
    /// headers.insert("accept-language", HeaderValue::from_static("en"));
    /// let client = Client::builder().default_headers(headers).build();
    /// ```
    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        // `extend` replaces a name with all the values `headers` has for it.
        self.default_headers.0.extend(headers);
        self
    }

    /// Send `User-Agent: value` with every request that does not set its own.
    ///
    /// By default the client sends no `User-Agent`: it does not name itself
    /// for the app. Some servers refuse a request without one, so an app that
    /// calls servers it does not run should set its name and version:
    ///
    /// ```
    /// use euripos::Client;
    /// use euripos::http::HeaderValue;
    ///
    /// let agent = HeaderValue::from_static("my-app/1.2");
    /// let client = Client::builder().user_agent(agent).build();
    /// ```
    ///
    /// This is the `User-Agent` of [`default_headers`](Self::default_headers):
    /// of the two, the last call that names it wins.
    pub fn user_agent(mut self, value: HeaderValue) -> Self {
        self.default_headers.0.insert(header::USER_AGENT, value);
        self
    }

    /// How many redirects a request follows before it fails as
    /// [`ErrorKind::Redirect`](crate::ErrorKind::Redirect). Defaults to 10;
    /// `0` follows none, and returns each redirect response as it is.
    ///
    /// A `301`, `302`, `303`, `307` or `308` response with an `http` or
    /// `https` `Location` is followed (RFC 9110 §15.4). `303`, and `301` or
    /// `302` to a `POST`, are followed with a `GET` and no body; the others
    /// resend the request as it was, unless its body streams and cannot be
    /// sent again, when the redirect response is returned. When the origin
    /// changes, `Authorization`, `Proxy-Authorization`, `Cookie`, `Host` and
    /// every header with a value marked
    /// [sensitive](HeaderValue::set_sensitive) are not sent to it, nor to any
    /// later hop. The whole chain runs under one
    /// [`total_timeout`](Self::total_timeout).
    pub fn max_redirects(mut self, max: u32) -> Self {
        self.max_redirects = max;
        self
    }

    /// How many times a request is sent again when it fails in a way that may
    /// pass. Defaults to `0`: the failure is returned at once.
    ///
    /// Only a request with an idempotent method (RFC 9110 §9.2.2: `GET`,
    /// `HEAD`, `OPTIONS`, `TRACE`, `PUT` or `DELETE`) or marked
    /// [`Idempotent`](crate::Idempotent) is sent again, and only when its
    /// body is held in memory, not one from [`Body::wrap`]. It is sent again
    /// when no connection could be made, when the connection broke or timed
    /// out before the response, when the network changed
    /// ([`ErrorKind::NetworkChanged`](crate::ErrorKind::NetworkChanged)), and
    /// when the server answered `429` or `503`. A failure while the response
    /// body is read is returned to its reader.
    ///
    /// Before each retry the client waits, longer each time, and at least as
    /// long as the server's `Retry-After` asks. After a network change it
    /// does not wait. All of it runs under one
    /// [`total_timeout`](Self::total_timeout): a wait that would outlast that
    /// is not started, and the last error or response is returned. The
    /// client also limits how many retries it sends in all, so while many of
    /// its requests fail, some are not sent again.
    ///
    /// A request that never reached the server, because its reused
    /// connection had closed, is sent again whatever this is set to.
    pub fn max_retries(mut self, max: u32) -> Self {
        self.max_retries = max;
        self
    }

    /// Whether the client tries the addresses of a server a short while apart,
    /// and uses the first that connects (Happy Eyeballs). Defaults to `false`.
    ///
    /// By default the client tries the addresses in the order the system lists
    /// them, each once the one before has failed. An address that does not
    /// answer at all, such as an IPv6 one on a network where IPv6 is broken,
    /// then holds the request until
    /// [`connect_timeout`](Self::connect_timeout) fails it, even where another
    /// address works.
    ///
    /// With `true`, the client looks up the IPv6 and the IPv4 addresses at the
    /// same time and takes them in turn, IPv6 first even where the system is
    /// set to prefer IPv4. It starts a new attempt 250 milliseconds after the
    /// last one, or at once when that one fails. The first to connect is used
    /// and the others are closed, so a server may see connections that close
    /// without sending anything. After a [`suspend`](Client::suspend) or a
    /// [`resume`](Client::resume), attempts still in progress start over.
    ///
    /// With the `https-records` feature on, the client also asks for the
    /// HTTPS records (RFC 9460) of the server of an `https` request, and tries
    /// the hosts and ports they name before the request's own. The certificate
    /// is still checked for the request's host.
    ///
    /// On macOS and iOS this changes only how the addresses of
    /// [`resolve`](Self::resolve) are tried: the system looks names up and
    /// races their addresses itself, whatever this is set to.
    pub fn happy_eyeballs(mut self, enabled: bool) -> Self {
        self.happy_eyeballs = enabled;
        self
    }

    /// Whether the client sets each new HTTP/2 connection up for the network
    /// it is on, by what it knows of that network
    /// ([`Client::network_quality`]). Defaults to `false`.
    ///
    /// By default every HTTP/2 connection lets a server send 2 MiB of a
    /// response, and 5 MiB of all responses together, before the client has
    /// read any of it. On a fast network with a long round trip that limits
    /// the speed of a download. No connection is checked while it is quiet, so
    /// one that died is noticed only when a request on it times out.
    ///
    /// With `true`, where the network's round-trip time is known:
    ///
    /// - If its throughput is known as well, and the two ask for more than the
    ///   default, a new connection lets a server send more: up to 16 MiB of a
    ///   response and 19 MiB in all. The client may then hold that much memory
    ///   for responses the app has not read.
    /// - If the network is known not to be metered or constrained
    ///   ([`CostClass::Unmetered`](crate::CostClass::Unmetered)), a connection
    ///   with a request in progress that has received nothing for 10 seconds is
    ///   asked for a sign of life. It is closed when none comes within 5
    ///   seconds and ten round trips, at most 15 seconds, and the requests on
    ///   it fail. A connection with no request in progress is not asked, but
    ///   the time it was idle counts towards the 10 seconds: a request on one
    ///   that was idle for longer has it asked at once.
    ///
    /// A connection keeps what it was opened with. The first one on a network
    /// the client knows nothing of is therefore set up as by default, unless
    /// [`Client::seed_network_quality`] told it. On Windows the round-trip
    /// time is known only from there.
    pub fn adaptive_http2(mut self, enabled: bool) -> Self {
        self.adaptive_http2 = enabled;
        self
    }

    /// How long establishing the transport connection may take, from
    /// resolving the name to the connection being open. Defaults to 10
    /// seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.connect = timeout;
        self
    }

    /// How long the TLS handshake may take once the connection is open.
    /// Defaults to 10 seconds.
    pub fn tls_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.tls = timeout;
        self
    }

    /// How long a whole request may take, from sending it to the end of the
    /// response body. Defaults to 30 seconds.
    pub fn total_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.total = timeout;
        self
    }

    /// How long a request may go without progress while it waits for the
    /// response: for its head once a connection is ready, and for each later
    /// piece of its body. Defaults to 30 seconds.
    ///
    /// Sending the request body is progress: each piece of it the connection
    /// takes starts the time again, so an upload may take longer than this
    /// while it keeps moving. One that stops, because the server takes no
    /// more or the body's source yields nothing, fails as
    /// [`TimeoutKind::ReadStall`](crate::TimeoutKind::ReadStall). The time
    /// the caller spends between reads of the response body is not counted.
    /// [`total_timeout`](Self::total_timeout) bounds both, so a long upload
    /// raises that one.
    pub fn read_stall_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.read_stall = timeout;
        self
    }

    /// The client these settings describe.
    #[must_use]
    pub fn build(mut self) -> Client {
        let trust = Trust::new(std::mem::take(&mut self.tls));
        self.build_with(trust)
    }

    /// The client these settings describe, trusting servers as `trust` says.
    fn build_with(self, trust: Trust) -> Client {
        Client {
            timeouts: self.timeouts,
            max_redirects: self.max_redirects,
            retry: Policy::new(self.max_retries).map(Arc::new),
            cookies: self.cookie_store.then(Arc::default),
            default_headers: Arc::new(self.default_headers),
            proxy: Arc::new(self.proxy),
            pins: Arc::new(self.pins),
            pool: Arc::new(Pool::new(
                self.timeouts,
                trust,
                self.happy_eyeballs.then(Racing::default),
                self.adaptive_http2,
            )),
            _unwind: NotUnwindSafe::default(),
        }
    }
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Client;
    use crate::timeout::Timeouts;
    use std::time::Duration;

    #[test]
    fn builder_records_each_timeout_and_leaves_the_rest_default() {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(1))
            .read_stall_timeout(Duration::from_secs(4))
            .build();
        assert_eq!(
            client.timeouts,
            Timeouts {
                connect: Duration::from_secs(1),
                read_stall: Duration::from_secs(4),
                ..Timeouts::default()
            }
        );
        let client = Client::builder()
            .tls_timeout(Duration::from_secs(2))
            .total_timeout(Duration::from_secs(3))
            .build();
        assert_eq!(client.timeouts.tls, Duration::from_secs(2));
        assert_eq!(client.timeouts.total, Duration::from_secs(3));
        assert_eq!(Client::new().timeouts, Timeouts::default());
    }

    #[test]
    fn builder_records_the_redirect_limit_and_defaults_to_ten() {
        assert_eq!(Client::new().max_redirects, 10);
        assert_eq!(Client::builder().max_redirects(0).build().max_redirects, 0);
    }

    #[test]
    fn retries_are_off_by_default_and_share_a_budget_between_clones() {
        assert!(Client::new().retry.is_none());
        let client = Client::builder().max_retries(2).build();
        let clone = client.clone();
        let (Some(policy), Some(cloned)) = (&client.retry, &clone.retry) else {
            panic!("both clients retry");
        };
        assert_eq!(policy.max(), 2);
        assert!(std::sync::Arc::ptr_eq(policy, cloned));
    }

    /// The request reaches the origin through a proxy on this host: one to
    /// this host itself has no network to lose.
    #[tokio::test]
    async fn a_request_whose_network_changed_is_sent_again_on_the_new_one() {
        use crate::monitor::Stay;
        use crate::pool::Pool;
        use crate::tls::Trust;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy = format!("http://{}", listener.local_addr().expect("address"));
        let (number, now) = tokio::sync::watch::channel(0);
        let network = std::sync::Arc::new(move || Some(Stay::current(&now)));
        let mut client = Client::builder()
            .proxy(crate::Proxy::new(&proxy).expect("proxy"))
            .max_retries(1)
            .build();
        client.pool = std::sync::Arc::new(Pool::on(client.timeouts, Trust::platform(), network));

        let request = http::Request::get("http://origin.example/")
            .body(())
            .expect("request");
        let sent = tokio::spawn(client.send(request));
        let mut buffer = [0; 1024];
        let (mut first, _) = listener.accept().await.expect("the first attempt");
        assert!(first.read(&mut buffer).await.expect("a request") > 0);
        number.send_modify(|number| *number += 1);
        drop(first);
        let (mut second, _) = listener.accept().await.expect("the second attempt");
        assert!(second.read(&mut buffer).await.expect("a request") > 0);
        second
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .expect("answer");
        let response = sent.await.expect("it does not panic").expect("an answer");
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    /// The close and the request reach the client's connection task together,
    /// as when a server closes an idle connection just before a request. The
    /// runtime has one thread and looks for socket events after every task, so
    /// the order is fixed: the server closes, and the close arrives, while
    /// that thread is blocked, the request is queued, the empty task runs, the
    /// runtime sees the close, and only then does the connection task run and
    /// find both.
    #[test]
    fn a_request_that_finds_its_reused_connection_closed_moves_to_a_new_one() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc::channel;

        /// Bounds every wait, so a request that is never answered fails the
        /// test.
        const BOUND: Duration = Duration::from_secs(10);

        /// Reads one request with a four-byte body from `stream` and answers
        /// it.
        fn serve(stream: &mut TcpStream) -> String {
            let mut read = Vec::new();
            let mut byte = [0];
            while !read.ends_with(b"\r\n\r\nbody") {
                stream.read_exact(&mut byte).expect("a request");
                read.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .expect("answer");
            String::from_utf8(read).expect("a utf-8 request")
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let (close, closing) = channel();
        let (closed, wait_closed) = channel();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("the first connection");
            serve(&mut first);
            closing.recv_timeout(BOUND).expect("told to close");
            // The drop returns once the client's kernel has acknowledged the
            // close, so the request is not written before it arrives.
            socket2::SockRef::from(&first)
                .set_linger(Some(BOUND))
                .expect("linger");
            drop(first);
            closed.send(()).expect("the test is waiting");
            let (mut second, _) = listener.accept().expect("the second connection");
            serve(&mut second)
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .event_interval(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let client = Client::builder().no_proxy().total_timeout(BOUND).build();
            let post = async || {
                let request = http::Request::post(format!("http://{address}/path?query"))
                    .body("body")
                    .expect("request");
                let response = client.send(request).await.expect("an answer");
                response.into_body().text().await.expect("a body")
            };
            assert_eq!(post().await, "ok");
            // Lets the connection task see the end of the exchange.
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            close.send(()).expect("the server is waiting");
            wait_closed.recv_timeout(BOUND).expect("the server closed");
            crate::platform::block_until_close_is_delivered();
            tokio::spawn(async {});
            assert_eq!(post().await, "ok");
        });
        let request = server.join().expect("the server").to_ascii_lowercase();
        assert!(
            request.starts_with("post /path?query http/1.1\r\n"),
            "{request}"
        );
        assert_eq!(request.matches("\r\nhost: ").count(), 1, "{request}");
    }

    #[test]
    fn the_cookie_store_is_off_by_default_and_shared_by_clones() {
        assert!(Client::new().cookies.is_none());
        let client = Client::builder().cookie_store(true).build();
        let clone = client.clone();
        let (Some(store), Some(cloned)) = (&client.cookies, &clone.cookies) else {
            panic!("both clients keep cookies");
        };
        assert!(std::sync::Arc::ptr_eq(store, cloned));
    }

    #[test]
    fn debug_output_names_the_default_headers_and_hides_their_values() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer secret"),
        );
        let builder = Client::builder().default_headers(headers);
        let printed = format!("{builder:?}");
        assert!(printed.contains("authorization"), "{printed}");
        assert!(!printed.contains("secret"), "{printed}");
        let printed = format!("{:?}", builder.build());
        assert!(printed.contains("authorization"), "{printed}");
        assert!(!printed.contains("secret"), "{printed}");
    }

    #[test]
    fn the_proxy_defaults_to_the_platform_and_the_last_setting_wins() {
        use crate::proxy::Setting;
        assert!(matches!(*Client::new().proxy, Setting::System));
        let proxy = crate::Proxy::new("http://proxy.example").expect("proxy");
        let client = Client::builder().no_proxy().proxy(proxy.clone()).build();
        assert!(matches!(*client.proxy, Setting::Fixed(_)));
        let client = Client::builder().proxy(proxy).no_proxy().build();
        assert!(matches!(*client.proxy, Setting::Direct));
    }

    #[test]
    fn client_is_send_sync_and_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Client>();
    }

    /// TLS over loopback: a server presenting a self-signed certificate for
    /// `localhost`, and clients that trust it.
    mod tls {
        use super::Client;
        use crate::tls::{Trust, with_alpn};
        use crate::{Body, ClientBuilder, Error, ErrorKind, Proxy};
        use http::{Method, Request, Response, Version};
        use http_body::Body as _;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto;
        use rustls::client::WebPkiServerVerifier;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
        };
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use socket2::SockRef;
        use std::future::poll_fn;
        use std::net::SocketAddr;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;
        use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::Notify;
        use tokio_rustls::TlsAcceptor;

        struct Server {
            address: SocketAddr,
            certificate: CertificateDer<'static>,
            accepted: Arc<AtomicUsize>,
        }

        /// Accepts TLS as `localhost` offering `alpn`, with the self-signed
        /// certificate it presents.
        fn acceptor(alpn: &[&[u8]]) -> (TlsAcceptor, CertificateDer<'static>) {
            let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("a self-signed certificate");
            let certificate = key.cert.der().clone();
            let private =
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
            let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private)
            .expect("the key matches the certificate");
            config.alpn_protocols = alpn.iter().map(|id| id.to_vec()).collect();
            (TlsAcceptor::from(Arc::new(config)), certificate)
        }

        /// A TLS server offering `alpn`, answering every request with
        /// `hello`.
        async fn server(alpn: &[&[u8]]) -> Server {
            let (acceptor, certificate) = acceptor(alpn);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let service =
                            hyper::service::service_fn(|request: Request<_>| async move {
                                if request.uri().path() == "/hang" {
                                    std::future::pending::<()>().await;
                                }
                                Ok::<_, Error>(Response::new(Body::from("hello")))
                            });
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            });
            Server {
                address,
                certificate,
                accepted,
            }
        }

        /// A client that trusts only `server`'s certificate and connects to
        /// it directly, whatever proxy the environment names.
        fn client(server: &Server) -> Client {
            client_with(server, Client::builder().no_proxy())
        }

        /// A client from `builder` that trusts only `server`'s certificate.
        fn client_with(server: &Server, builder: ClientBuilder) -> Client {
            builder
                .total_timeout(Duration::from_secs(10))
                .build_with(trust(webpki(server)))
        }

        /// A verifier that trusts only `server`'s certificate.
        fn webpki(server: &Server) -> Arc<WebPkiServerVerifier> {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(server.certificate.clone()).expect("a valid root");
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .expect("a verifier")
        }

        /// What a client whose certificates `verifier` checks trusts.
        fn trust(verifier: Arc<dyn ServerCertVerifier>) -> Trust {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default versions")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            Trust::Fixed(Arc::new(with_alpn(config)))
        }

        /// A verifier that blocks its thread, as a platform's does while it
        /// fetches revocation data, before it asks `inner`.
        #[derive(Debug)]
        struct Blocking {
            inner: Arc<WebPkiServerVerifier>,
            /// Told when a verification starts.
            started: Arc<Notify>,
            /// Blocks a verification until the sender is dropped, or for
            /// [`Blocking::LIMIT`].
            release: Mutex<mpsc::Receiver<()>>,
            /// Verifications that no longer block.
            released: Arc<AtomicUsize>,
        }

        impl Blocking {
            /// Bounds a test in which nothing else runs meanwhile.
            const LIMIT: Duration = Duration::from_secs(5);
        }

        impl ServerCertVerifier for Blocking {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                intermediates: &[CertificateDer<'_>],
                server_name: &ServerName<'_>,
                ocsp_response: &[u8],
                now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                self.started.notify_one();
                let release = self.release.lock().expect("no test panics holding it");
                let _ = release.recv_timeout(Self::LIMIT);
                self.released.fetch_add(1, Ordering::SeqCst);
                self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls12_signature(message, cert, dss)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls13_signature(message, cert, dss)
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.inner.supported_verify_schemes()
            }
        }

        /// A [`Blocking`] verifier for `server`, and what releases it once
        /// dropped.
        fn blocking(server: &Server) -> (Arc<Blocking>, mpsc::Sender<()>) {
            let (release, blocked) = mpsc::channel();
            let verifier = Blocking {
                inner: webpki(server),
                started: Arc::default(),
                release: Mutex::new(blocked),
                released: Arc::default(),
            };
            (Arc::new(verifier), release)
        }

        /// On one thread, as `tokio::test` runs it: were the verifier called
        /// on the runtime, no other request could go on before it returns.
        #[tokio::test]
        async fn a_verifier_that_blocks_does_not_stall_other_requests() {
            let server = server(&[b"h2", b"http/1.1"]).await;
            let (verifier, release) = blocking(&server);
            let waiting = Client::builder()
                .no_proxy()
                .build_with(trust(verifier.clone()));
            let request = Request::get(format!("https://localhost:{}/", server.address.port()))
                .body(())
                .expect("request");
            let waiting = tokio::spawn(async move { waiting.send(request).await });
            verifier.started.notified().await;

            let other = get(&client(&server), &server).await;
            assert_eq!(other, (Version::HTTP_2, "hello".into()));
            assert_eq!(
                verifier.released.load(Ordering::SeqCst),
                0,
                "the other request waited for the verifier"
            );

            drop(release);
            let response = waiting.await.expect("no panic").expect("a response");
            assert_eq!(text(response.into_body()).await, "hello");
        }

        #[tokio::test]
        async fn the_tls_timeout_fires_while_the_verifier_blocks() {
            let server = server(&[b"h2", b"http/1.1"]).await;
            let (verifier, release) = blocking(&server);
            let client = Client::builder()
                .no_proxy()
                .tls_timeout(Duration::from_millis(300))
                .build_with(trust(verifier.clone()));
            let request = Request::get(format!("https://localhost:{}/", server.address.port()))
                .body(())
                .expect("request");
            let error = client
                .send(request)
                .await
                .expect_err("the certificate is not verified in time");
            assert_eq!(error.kind(), ErrorKind::Timeout(crate::TimeoutKind::Tls));
            assert_eq!(
                verifier.released.load(Ordering::SeqCst),
                0,
                "the timeout waited for the verifier"
            );
            drop(release);
        }

        async fn text(mut body: Body) -> String {
            let mut out = Vec::new();
            while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                if let Ok(data) = frame.expect("the body arrives").into_data() {
                    out.extend_from_slice(&data);
                }
            }
            String::from_utf8(out).expect("utf-8")
        }

        async fn get(client: &Client, server: &Server) -> (Version, String) {
            let uri = format!("https://localhost:{}/", server.address.port());
            let request = Request::get(uri).body(()).expect("request");
            let response = client.send(request).await.expect("a response");
            (response.version(), text(response.into_body()).await)
        }

        #[tokio::test]
        async fn alpn_h2_shares_one_connection_between_requests() {
            let server = server(&[b"h2", b"http/1.1"]).await;
            let client = client(&server);
            for _ in 0..3 {
                assert_eq!(
                    get(&client, &server).await,
                    (Version::HTTP_2, "hello".into())
                );
            }
            let concurrent = futures_join(&client, &server).await;
            assert!(concurrent.iter().all(|got| got.0 == Version::HTTP_2));
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// The connection may be dead, with nothing to say so: the next request
        /// does not wait on it too, while one already on it goes on.
        #[tokio::test]
        async fn an_h2_connection_a_request_stalled_on_is_not_reused() {
            let server = server(&[b"h2"]).await;
            let stall = Duration::from_millis(200);
            let client = client_with(
                &server,
                Client::builder().no_proxy().read_stall_timeout(stall),
            );
            let uri = format!("https://localhost:{}/", server.address.port());
            let request = Request::get(&uri).body(()).expect("request");
            let unread = client.send(request).await.expect("a response");
            let request = Request::get(format!("{uri}hang"))
                .body(())
                .expect("request");
            let error = client
                .send(request)
                .await
                .expect_err("it is never answered");
            assert_eq!(
                error.kind(),
                crate::ErrorKind::Timeout(crate::TimeoutKind::ReadStall)
            );
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
            get(&client, &server).await;
            assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
            assert_eq!(text(unread.into_body()).await, "hello");
        }

        /// A suspended client still shares a connection between the requests
        /// it has in flight, and keeps none after them; one a request holds
        /// across a suspend or a resume takes no later request.
        #[tokio::test]
        async fn an_h2_connection_is_not_shared_across_a_suspend_or_a_resume() {
            let server = server(&[b"h2"]).await;
            let client = client(&server);
            let unread = async || {
                let uri = format!("https://localhost:{}/", server.address.port());
                let request = Request::get(uri).body(()).expect("request");
                client.send(request).await.expect("a response")
            };
            let accepted = || server.accepted.load(Ordering::SeqCst);

            let before = unread().await;
            assert_eq!(accepted(), 1);
            client.suspend();
            let during = unread().await;
            assert_eq!(accepted(), 2);
            get(&client, &server).await;
            assert_eq!(accepted(), 2, "one is in use");
            assert_eq!(text(during.into_body()).await, "hello");
            let during = unread().await;
            assert_eq!(accepted(), 3, "an idle one was kept");

            client.resume();
            get(&client, &server).await;
            assert_eq!(accepted(), 4);
            for old in [before, during] {
                assert_eq!(text(old.into_body()).await, "hello");
            }
            get(&client, &server).await;
            assert_eq!(accepted(), 4);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn concurrent_first_requests_to_an_h2_origin_all_succeed() {
            let server = server(&[b"h2", b"http/1.1"]).await;
            let client = client(&server);
            let concurrent = futures_join(&client, &server).await;
            assert!(
                concurrent
                    .iter()
                    .all(|got| *got == (Version::HTTP_2, "hello".into())),
                "{concurrent:?}"
            );
        }

        #[tokio::test]
        async fn without_alpn_h2_the_client_falls_back_to_http1_and_reuses_it() {
            let server = server(&[b"http/1.1"]).await;
            let client = client(&server);
            for _ in 0..3 {
                assert_eq!(
                    get(&client, &server).await,
                    (Version::HTTP_11, "hello".into())
                );
            }
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// A proxy on loopback that opens every tunnel it is asked for,
        /// recording each `CONNECT`'s target, and the address it listens on.
        async fn tunnelling_proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let targets = Arc::new(Mutex::new(Vec::new()));
            let record = targets.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let record = record.clone();
                    tokio::spawn(async move {
                        let service = hyper::service::service_fn(move |request: Request<_>| {
                            let target = request.uri().to_string();
                            let connect = request.method() == Method::CONNECT;
                            record.lock().expect("the record").push(target.clone());
                            tokio::spawn(async move {
                                let Ok(upgraded) = hyper::upgrade::on(request).await else {
                                    return;
                                };
                                let Ok(mut origin) = tokio::net::TcpStream::connect(target).await
                                else {
                                    return;
                                };
                                let _ = tokio::io::copy_bidirectional(
                                    &mut TokioIo::new(upgraded),
                                    &mut origin,
                                )
                                .await;
                            });
                            let status = if connect { 200 } else { 405 };
                            async move {
                                Ok::<_, Error>(
                                    Response::builder()
                                        .status(status)
                                        .body(Body::empty())
                                        .expect("a valid response"),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tcp), service)
                            .with_upgrades()
                            .await;
                    });
                }
            });
            (address, targets)
        }

        /// An `https` request through a proxy reaches the origin through a
        /// `CONNECT` tunnel, verifies the origin's certificate for its own
        /// name, and negotiates HTTP/2 end to end; later requests share the
        /// tunnel.
        #[tokio::test]
        async fn https_through_a_proxy_tunnels_and_negotiates_h2_with_the_origin() {
            let server = server(&[b"h2", b"http/1.1"]).await;
            let (proxy, targets) = tunnelling_proxy().await;
            let proxy = Proxy::new(&format!("http://{proxy}")).expect("proxy");
            let client = client_with(&server, Client::builder().proxy(proxy));
            for _ in 0..2 {
                assert_eq!(
                    get(&client, &server).await,
                    (Version::HTTP_2, "hello".into())
                );
            }
            assert_eq!(
                *targets.lock().expect("the record"),
                [format!("localhost:{}", server.address.port())]
            );
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// What an HTTP/2 server does with a request it is sent.
        enum Reply {
            Refuse,
            /// Resets the stream with an error that does not say whether the
            /// request was processed.
            Reset,
            /// Closes the connection, saying nothing over HTTP/2.
            Break,
            Answer,
        }

        /// A TLS server that speaks HTTP/2 and treats each request as the
        /// next of `replies` says, then answers the rest, and counts them.
        async fn refusing(replies: Vec<Reply>) -> (Server, Arc<AtomicUsize>) {
            let (acceptor, certificate) = acceptor(&[b"h2"]);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(AtomicUsize::new(0));
            let (counter, seen) = (accepted.clone(), requests.clone());
            tokio::spawn(async move {
                let mut replies = replies.into_iter();
                while let Ok((tcp, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let tls = acceptor.accept(tcp).await.expect("a TLS client");
                    let mut connection = h2::server::handshake(tls).await.expect("HTTP/2");
                    while let Some(Ok((_request, mut respond))) = connection.accept().await {
                        seen.fetch_add(1, Ordering::SeqCst);
                        match replies.next().unwrap_or(Reply::Answer) {
                            Reply::Refuse => respond.send_reset(h2::Reason::REFUSED_STREAM),
                            Reply::Reset => respond.send_reset(h2::Reason::INTERNAL_ERROR),
                            Reply::Break => break,
                            Reply::Answer => {
                                respond
                                    .send_response(Response::new(()), false)
                                    .and_then(|mut body| body.send_data("hello".into(), true))
                                    .expect("answer");
                            }
                        }
                    }
                }
            });
            let server = Server {
                address,
                certificate,
                accepted,
            };
            (server, requests)
        }

        fn post(server: &Server, body: Body) -> Request<Body> {
            Request::post(format!("https://localhost:{}/", server.address.port()))
                .body(body)
                .expect("request")
        }

        /// A server that refuses a stream has not processed it, so the
        /// request is sent again, whatever its method.
        #[tokio::test]
        async fn a_refused_h2_request_is_sent_again() {
            let (server, requests) = refusing(vec![Reply::Refuse]).await;
            let response = client(&server)
                .send(post(&server, Body::from("body")))
                .await
                .expect("the second attempt is answered");
            assert_eq!(text(response.into_body()).await, "hello");
            assert_eq!(requests.load(Ordering::SeqCst), 2);
        }

        /// A server that resets a stream for another reason may have processed
        /// the request, so it is not sent again.
        #[tokio::test]
        async fn an_h2_request_reset_before_its_head_fails_and_is_not_sent_again() {
            let (server, requests) = refusing(vec![Reply::Reset]).await;
            let client = client(&server);
            let error = client
                .send(post(&server, Body::from("body")))
                .await
                .expect_err("the stream was reset");
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert_eq!(requests.load(Ordering::SeqCst), 1);
            // The reset ends the stream alone, not its connection.
            assert_eq!(get(&client, &server).await.1, "hello");
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// A TLS server that speaks HTTP/2 and answers `/hang` with nothing,
        /// `/stall` with a head and no more, `/trickle` with a head and then a
        /// byte every few milliseconds without end, `/reset` with a head and
        /// `he` and then, once told to, a reset, and any other path with
        /// `hello`.
        async fn misbehaving() -> (Server, Arc<Notify>) {
            let (acceptor, certificate) = acceptor(&[b"h2"]);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            let reset = Arc::new(Notify::new());
            let resets = reset.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let tls = acceptor.accept(tcp).await.expect("a TLS client");
                    let mut connection = h2::server::handshake(tls).await.expect("HTTP/2");
                    let resets = resets.clone();
                    tokio::spawn(async move {
                        while let Some(Ok((request, respond))) = connection.accept().await {
                            let path = request.uri().path().to_owned();
                            tokio::spawn(misbehave(path, respond, resets.clone()));
                        }
                    });
                }
            });
            let server = Server {
                address,
                certificate,
                accepted,
            };
            (server, reset)
        }

        async fn misbehave(
            path: String,
            mut respond: h2::server::SendResponse<bytes::Bytes>,
            reset: Arc<Notify>,
        ) {
            if path == "/hang" {
                std::future::pending::<()>().await;
            }
            let mut body = respond
                .send_response(Response::new(()), false)
                .expect("a head");
            match path.as_str() {
                "/stall" => std::future::pending().await,
                // Until the client resets the stream.
                "/trickle" => {
                    while body.send_data("x".into(), false).is_ok() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                "/reset" => {
                    body.send_data("he".into(), false).expect("data");
                    // Until the client has the data: a reset drops what is
                    // not sent yet.
                    reset.notified().await;
                    body.send_reset(h2::Reason::INTERNAL_ERROR);
                }
                _ => body.send_data("hello".into(), true).expect("data"),
            }
        }

        /// What a request for `path` failed with, before or after its head.
        async fn failure(client: &Client, server: &Server, path: &str) -> ErrorKind {
            let uri = format!("https://localhost:{}{path}", server.address.port());
            let request = Request::get(uri).body(()).expect("request");
            let read = async { client.send(request).await?.into_body().bytes().await };
            let read = tokio::time::timeout(Duration::from_secs(10), read).await;
            let read = read.expect("a timeout of the client's ends it");
            read.expect_err("it has no end").kind()
        }

        /// The total timeout bounds the wait for the head and a body that
        /// never stalls, as over HTTP/1.1 (`tests/timeouts.rs`).
        #[tokio::test]
        async fn the_total_timeout_bounds_an_h2_request() {
            let (server, _reset) = misbehaving().await;
            let builder = Client::builder()
                .no_proxy()
                .total_timeout(Duration::from_millis(500));
            let client = builder.build_with(trust(webpki(&server)));
            for path in ["/hang", "/trickle"] {
                assert_eq!(
                    failure(&client, &server, path).await,
                    ErrorKind::Timeout(crate::TimeoutKind::Total),
                    "{path}"
                );
            }
        }

        /// The wait for the next piece of a body is bounded too; that for the
        /// head is in `an_h2_connection_a_request_stalled_on_is_not_reused`.
        #[tokio::test]
        async fn the_read_stall_timeout_bounds_an_h2_body() {
            let (server, _reset) = misbehaving().await;
            let stall = Duration::from_millis(500);
            let builder = Client::builder().no_proxy().read_stall_timeout(stall);
            let client = client_with(&server, builder);
            assert_eq!(
                failure(&client, &server, "/stall").await,
                ErrorKind::Timeout(crate::TimeoutKind::ReadStall)
            );
        }

        /// A reset ends the body it cut short with an error, rather than as
        /// if it were whole, and leaves the other streams alone.
        #[tokio::test]
        async fn an_h2_stream_reset_in_its_body_fails_it_and_no_other() {
            let (server, reset) = misbehaving().await;
            let client = client(&server);
            let send = async |path: &str| {
                let uri = format!("https://localhost:{}{path}", server.address.port());
                let request = Request::get(uri).body(()).expect("request");
                client.send(request).await.expect("a head").into_body()
            };
            let other = send("/").await;
            let mut body = send("/reset").await;
            assert_eq!(body.chunk().await.expect("data").expect("data"), "he");
            reset.notify_one();
            let error = body.chunk().await.expect_err("the stream was reset");
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert_eq!(body.chunk().await.expect("it has ended"), None);
            assert_eq!(text(other).await, "hello");
            assert_eq!(get(&client, &server).await.1, "hello");
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// Reads a request's head from `stream` and answers it.
        async fn answer(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("a request"));
            }
            let response = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
            stream.write_all(response).await.expect("answer");
            stream.flush().await.expect("answer");
        }

        /// A connection handed out from the cache that closes before the
        /// request takes it is replaced, and nothing was sent on it.
        ///
        /// The cache looks at what it holds as a request arrives, so the one
        /// here arrives while the first connection is in use, and waits for
        /// that or for one of its own, whose handshake never ends. It is given
        /// the first as that comes back, and is not polled again until the
        /// client has closed it in answer to the server.
        #[tokio::test]
        async fn a_connection_that_closes_between_the_cache_and_its_request_is_replaced() {
            let (acceptor, certificate) = acceptor(&[b"http/1.1"]);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            let waiting = Arc::new(Notify::new());
            let close = Arc::new(Notify::new());
            let closed = Arc::new(Notify::new());
            let (is_waiting, closing, is_closed) = (waiting.clone(), close.clone(), closed.clone());
            tokio::spawn(async move {
                let accept = async || {
                    let (tcp, _) = listener.accept().await.expect("a connection");
                    counter.fetch_add(1, Ordering::SeqCst);
                    tcp
                };
                let mut first = acceptor.accept(accept().await).await.expect("TLS");
                answer(&mut first).await;
                let _never_answered = accept().await;
                is_waiting.notify_one();
                closing.notified().await;
                first.shutdown().await.expect("close");
                // Ends once the client has closed its side.
                let _ = first.read_to_end(&mut Vec::new()).await;
                is_closed.notify_one();
                let mut third = acceptor.accept(accept().await).await.expect("TLS");
                answer(&mut third).await;
                std::future::pending::<()>().await;
            });
            let server = Server {
                address,
                certificate,
                accepted,
            };
            let client = client(&server);
            let first = client
                .send(post(&server, Body::empty()))
                .await
                .expect("a response");
            let mut second = std::pin::pin!(client.send(post(&server, Body::empty())));
            tokio::select! {
                biased;
                _ = &mut second => panic!("it has no connection yet"),
                () = waiting.notified() => {}
            }
            assert_eq!(text(first.into_body()).await, "hello");
            close.notify_one();
            closed.notified().await;
            let response = second.await.expect("it moved to another connection");
            assert_eq!(text(response.into_body()).await, "hello");
            assert_eq!(server.accepted.load(Ordering::SeqCst), 3);
        }

        /// A connection that ends without a `GOAWAY` does not say whether the
        /// request was processed, so only a client that retries sends it
        /// again.
        #[tokio::test]
        async fn a_request_whose_h2_connection_breaks_is_sent_again_only_by_policy() {
            for (max, requests_seen) in [(0, 1), (1, 2)] {
                let (server, requests) = refusing(vec![Reply::Break]).await;
                let builder = Client::builder().no_proxy().max_retries(max);
                let mut request = post(&server, Body::from("body"));
                *request.method_mut() = Method::PUT;
                let sent = client_with(&server, builder).send(request).await;
                if max == 0 {
                    let error = sent.expect_err("the connection broke");
                    assert_eq!(error.kind(), ErrorKind::Protocol);
                } else {
                    let response = sent.expect("the retry is answered");
                    assert_eq!(text(response.into_body()).await, "hello");
                }
                assert_eq!(requests.load(Ordering::SeqCst), requests_seen);
            }
        }

        /// A server that keeps refusing fails the request after a bounded
        /// number of attempts.
        #[tokio::test]
        async fn an_h2_request_refused_every_time_fails() {
            let refusals = (0..20).map(|_| Reply::Refuse).collect();
            let (server, requests) = refusing(refusals).await;
            let error = client(&server)
                .send(post(&server, Body::from("body")))
                .await
                .expect_err("every attempt is refused");
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert_eq!(requests.load(Ordering::SeqCst), 4);
        }

        /// Each upload on a shared HTTP/2 connection has its own stall
        /// clock: one the server keeps reading completes however long it
        /// takes, and does not keep one it stopped reading alive.
        #[tokio::test]
        async fn an_h2_upload_stalls_only_when_its_own_stream_stops() {
            const STALL: Duration = Duration::from_millis(300);
            let (acceptor, certificate) = acceptor(&[b"h2"]);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let tls = acceptor.accept(tcp).await.expect("a TLS client");
                    // Room on the connection for what the stopped stream
                    // leaves unread, so only its own window is full.
                    let mut connection = h2::server::Builder::new()
                        .initial_connection_window_size(1 << 20)
                        .handshake::<_, bytes::Bytes>(tls)
                        .await
                        .expect("HTTP/2");
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        tokio::spawn(async move {
                            let stops = request.uri().path() == "/stops";
                            let mut body = request.into_body();
                            while let Some(Ok(piece)) = body.data().await {
                                if stops {
                                    std::future::pending::<()>().await;
                                }
                                tokio::time::sleep(Duration::from_millis(15)).await;
                                let _ = body.flow_control().release_capacity(piece.len());
                            }
                            respond
                                .send_response(Response::new(()), false)
                                .and_then(|mut body| body.send_data("hello".into(), true))
                                .expect("answer");
                        });
                    }
                }
            });
            let server = Server {
                address,
                certificate,
                accepted,
            };
            let client = client_with(
                &server,
                Client::builder().no_proxy().read_stall_timeout(STALL),
            );
            // The connection both uploads then share.
            assert_eq!(
                get(&client, &server).await,
                (Version::HTTP_2, "hello".into())
            );
            let upload = |path: &str| {
                let request = Request::post(format!("https://localhost:{}{path}", address.port()))
                    .body(vec![0; 768 << 10])
                    .expect("request");
                let sent = client.send(request);
                let start = std::time::Instant::now();
                async move { (sent.await, start.elapsed()) }
            };
            let ((progressing, took), (stopped, stalled_after)) =
                tokio::join!(upload("/progresses"), upload("/stops"));
            let response = progressing.expect("the upload completes");
            assert_eq!(text(response.into_body()).await, "hello");
            assert_eq!(
                stopped.expect_err("the upload stalls").kind(),
                ErrorKind::Timeout(crate::TimeoutKind::ReadStall)
            );
            assert!(
                STALL <= stalled_after && stalled_after < took,
                "stalled after {stalled_after:?}, the other took {took:?}"
            );
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        }

        /// A body that streams may be partly consumed, so a refused request
        /// that carries one fails.
        #[tokio::test]
        async fn a_refused_h2_request_with_a_streaming_body_is_not_sent_again() {
            let (server, requests) = refusing(vec![Reply::Refuse]).await;
            let error = client(&server)
                .send(post(&server, Body::wrap(Body::from("body"))))
                .await
                .expect_err("the body cannot be sent twice");
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert_eq!(requests.load(Ordering::SeqCst), 1);
        }

        /// An HTTP/2 connection the server closed with a `GOAWAY` while it
        /// was idle, where the close and the request reach the connection task
        /// together: see
        /// `a_request_that_finds_its_reused_connection_closed_moves_to_a_new_one`
        /// for how the order is fixed.
        #[test]
        fn a_request_that_finds_its_h2_connection_closed_moves_to_a_new_one() {
            let (acceptor, certificate) = acceptor(&[b"h2"]);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("non-blocking");
            let address = listener.local_addr().expect("address");
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            let (close, closing) = tokio::sync::oneshot::channel::<()>();
            let (closed, wait_closed) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(async move {
                    let listener = TcpListener::from_std(listener).expect("listener");
                    let mut closing = Some(closing);
                    while let Ok((tcp, _)) = listener.accept().await {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let socket = SockRef::from(&tcp).try_clone().expect("a second handle");
                        let tls = acceptor.accept(tcp).await.expect("a TLS client");
                        let mut connection = h2::server::handshake(tls).await.expect("HTTP/2");
                        let serve = async {
                            while let Some(Ok((_request, mut respond))) = connection.accept().await
                            {
                                respond
                                    .send_response(Response::new(()), false)
                                    .and_then(|mut body| body.send_data("hello".into(), true))
                                    .expect("answer");
                            }
                        };
                        match closing.take() {
                            Some(closing) => {
                                tokio::select! { () = serve => {}, _ = closing => {} }
                                connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                                let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
                                drop(connection);
                                // The last handle's drop returns once the
                                // client's kernel has acknowledged the close.
                                // macOS and iOS wait only on a blocking socket.
                                socket.set_nonblocking(false).expect("blocking");
                                socket
                                    .set_linger(Some(Duration::from_secs(10)))
                                    .expect("linger");
                                drop(socket);
                                closed.send(()).expect("the test is waiting");
                            }
                            None => serve.await,
                        }
                    }
                });
            });
            let server = Server {
                address,
                certificate,
                accepted,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .event_interval(1)
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let client = client(&server);
                assert_eq!(get(&client, &server).await.1, "hello");
                for _ in 0..32 {
                    tokio::task::yield_now().await;
                }
                close.send(()).expect("the server is waiting");
                wait_closed
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the server closed");
                crate::platform::block_until_close_is_delivered();
                tokio::spawn(async {});
                let response = client
                    .send(post(&server, Body::from("body")))
                    .await
                    .expect("the request moved to a new connection");
                assert_eq!(text(response.into_body()).await, "hello");
            });
            assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        }

        /// Four requests at once.
        async fn futures_join(client: &Client, server: &Server) -> Vec<(Version, String)> {
            let tasks: Vec<_> = (0..4)
                .map(|_| {
                    let client = client.clone();
                    let uri = format!("https://localhost:{}/", server.address.port());
                    tokio::spawn(async move {
                        let request = Request::get(uri).body(()).expect("request");
                        let response = client.send(request).await.expect("a response");
                        (response.version(), text(response.into_body()).await)
                    })
                })
                .collect();
            let mut out = Vec::new();
            for task in tasks {
                out.push(task.await.expect("the request task"));
            }
            out
        }
    }
}
