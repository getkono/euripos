//! The local fault server: HTTP/1.1 on loopback, written on the socket
//! because its faults are the connection's (a close while idle, a reset, a
//! response that stops), which an HTTP server library does not let through.
//!
//! In origin form:
//! - `/ok` answers `ok` and keeps the connection.
//! - `/then-close` answers `ok` and closes the connection once it is idle.
//! - `/then-reset` answers `ok` and resets the connection once it is idle.
//! - `/reset` resets the connection in place of an answer.
//! - `/stall` sends half of a response and no more.
//! - `/proxy.pac` answers a PAC script that names this server as the proxy
//!   for every host but [`SCRIPT_DIRECT`].
//!
//! In absolute form it is a proxy that answers [`VIA_PROXY`] itself, once
//! the request carries the credentials it was started with, if any.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;

/// What the proxy answers.
pub(crate) const VIA_PROXY: &str = "via proxy";

/// The one host the PAC script sends direct, which tells the script from a
/// fixed proxy. No resolver knows it (RFC 6761 §6.4).
pub(crate) const SCRIPT_DIRECT: &str = "direct.euripos-verify.invalid";

/// How long a connection stays open after an answer it closes behind, so
/// that the client has put it back in its pool.
const IDLE: Duration = Duration::from_millis(200);

/// The longest request head read.
const MAX_HEAD: u64 = 16 * 1024;

/// A running server; dropping it stops it from accepting.
pub(crate) struct FaultServer {
    pub(crate) address: SocketAddr,
    events: Arc<Events>,
    accepting: AbortHandle,
}

/// A request the server has read.
#[derive(Clone)]
pub(crate) struct Carried {
    /// The connection it came on, counted from 1 in the order of acceptance.
    pub(crate) connection: usize,
    pub(crate) target: String,
}

/// What has happened to the server's connections.
#[derive(Default)]
struct Events {
    connections: AtomicUsize,
    requests: Mutex<Vec<Carried>>,
    /// The PAC script was asked for.
    script_fetched: AtomicBool,
    /// A connection was closed or reset on purpose.
    ended: Notify,
    /// A client refused the certificate with a TLS alert.
    refused: Notify,
}

impl Drop for FaultServer {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// How the server ends a connection.
enum End {
    Close,
    Reset,
}

impl FaultServer {
    /// Starts a server on any free port.
    pub(crate) async fn start() -> io::Result<Self> {
        Self::start_on(0, None).await
    }

    /// Starts a server on `port`, any free one for 0, whose proxy wants the
    /// `Proxy-Authorization` value `credentials`.
    pub(crate) async fn start_on(port: u16, credentials: Option<&'static str>) -> io::Result<Self> {
        Self::accept(port, move |address, number, mut tcp, events| async move {
            if let Ok(end) = serve(&mut tcp, address, number, credentials, &events).await {
                if matches!(end, End::Reset) {
                    let _ = tcp.set_zero_linger();
                }
                drop(tcp);
                events.ended.notify_one();
            }
        })
        .await
    }

    /// Starts a server over TLS, with a certificate nobody has reason to
    /// trust.
    pub(crate) async fn start_untrusted() -> io::Result<Self> {
        let issued = rcgen::generate_simple_self_signed([Ipv4Addr::LOCALHOST.to_string()])
            .map_err(io::Error::other)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(
                vec![issued.cert.der().clone()],
                PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()).into(),
            )
            .map_err(io::Error::other)?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        Self::accept(0, move |address, number, tcp, events| {
            let acceptor = acceptor.clone();
            async move {
                match acceptor.accept(tcp).await {
                    Ok(mut tls) => {
                        let _ = serve(&mut tls, address, number, None, &events).await;
                    }
                    Err(error) if is_alert(&error) => events.refused.notify_one(),
                    Err(_) => {}
                }
            }
        })
        .await
    }

    async fn accept<F, Fut>(port: u16, connection: F) -> io::Result<Self>
    where
        F: Fn(SocketAddr, usize, TcpStream, Arc<Events>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let address = listener.local_addr()?;
        let events = Arc::<Events>::default();
        let counted = events.clone();
        let accepting = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let number = counted.connections.fetch_add(1, Ordering::Relaxed) + 1;
                tokio::spawn(connection(address, number, tcp, counted.clone()));
            }
        })
        .abort_handle();
        Ok(Self {
            address,
            events,
            accepting,
        })
    }

    /// `http://ADDRESS/PATH`.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    /// The requests the server has read, in order.
    pub(crate) fn requests(&self) -> Vec<Carried> {
        self.events
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many connections the server has accepted, and what each carried.
    pub(crate) fn describe_connections(&self) -> String {
        let requests = self.requests();
        let accepted = self.events.connections.load(Ordering::Relaxed);
        let each: Vec<String> = (1..=accepted)
            .map(|number| {
                let targets: Vec<&str> = requests
                    .iter()
                    .filter(|request| request.connection == number)
                    .map(|request| request.target.as_str())
                    .collect();
                if targets.is_empty() {
                    format!("{number}: no request")
                } else {
                    format!("{number}: {}", targets.join(" "))
                }
            })
            .collect();
        format!("connections accepted: {accepted} ({})", each.join(", "))
    }

    /// Whether anything has asked the server for its PAC script.
    pub(crate) fn script_fetched(&self) -> bool {
        self.events.script_fetched.load(Ordering::Relaxed)
    }

    /// Waits until the server has closed or reset a connection; `false`
    /// when it does not within `bound`.
    pub(crate) async fn ended(&self, bound: Duration) -> bool {
        tokio::time::timeout(bound, self.events.ended.notified())
            .await
            .is_ok()
    }

    /// Waits until a client has refused the certificate; `false` when none
    /// does within `bound`.
    pub(crate) async fn refused(&self, bound: Duration) -> bool {
        tokio::time::timeout(bound, self.events.refused.notified())
            .await
            .is_ok()
    }
}

fn is_alert(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .is_some_and(|error| matches!(error, rustls::Error::AlertReceived(_)))
}

/// A request's target and `Proxy-Authorization`; `None` once the client has
/// closed the connection.
async fn read_head(
    stream: &mut (impl AsyncBufReadExt + Unpin),
) -> io::Result<Option<(String, Option<String>)>> {
    let mut head = stream.take(MAX_HEAD);
    let mut line = String::new();
    if head.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let target = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut credentials = None;
    loop {
        line.clear();
        if head.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let header = line.trim_end();
        if header.is_empty() {
            return Ok(Some((target, credentials)));
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("proxy-authorization")
        {
            credentials = Some(value.trim().to_owned());
        }
    }
}

/// Answers `GET`s on `stream` until the client closes it, which is an error,
/// or a request asks for it to end.
async fn serve(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    address: SocketAddr,
    number: usize,
    credentials: Option<&str>,
    events: &Events,
) -> io::Result<End> {
    let mut stream = BufReader::new(stream);
    loop {
        let Some((target, presented)) = read_head(&mut stream).await? else {
            return Err(io::ErrorKind::UnexpectedEof.into());
        };
        // Before the answer, so that whoever has the answer finds it here.
        events
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Carried {
                connection: number,
                target: target.clone(),
            });
        let (status, body) = match target.as_str() {
            "/ok" | "/then-close" | "/then-reset" => ("200 OK", "ok".into()),
            "/reset" => return Ok(End::Reset),
            "/stall" => {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nok")
                    .await?;
                stream.flush().await?;
                // Until the client gives up.
                stream.read_u8().await?;
                continue;
            }
            "/proxy.pac" => {
                // Before the answer, so that no request the script routes
                // comes first.
                events.script_fetched.store(true, Ordering::Relaxed);
                (
                    "200 OK",
                    format!(
                        "function FindProxyForURL(url, host) \
                         {{ return host == \"{SCRIPT_DIRECT}\" ? \"DIRECT\" : \"PROXY {address}\"; }}"
                    ),
                )
            }
            target if target.starts_with("http://") => {
                if credentials.is_some() && presented.as_deref() != credentials {
                    ("407 Proxy Authentication Required", String::new())
                } else {
                    ("200 OK", VIA_PROXY.into())
                }
            }
            _ => ("404 Not Found", String::new()),
        };
        let kind = if target == "/proxy.pac" {
            "application/x-ns-proxy-autoconfig"
        } else {
            "text/plain"
        };
        let mut head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n",
            body.len()
        );
        if status.starts_with("407") {
            head.push_str("proxy-authenticate: Basic realm=\"verify\"\r\n");
        }
        let answer = format!("{head}\r\n{body}");
        stream.write_all(answer.as_bytes()).await?;
        stream.flush().await?;
        if target == "/then-close" || target == "/then-reset" {
            tokio::time::sleep(IDLE).await;
            return Ok(if target == "/then-close" {
                End::Close
            } else {
                End::Reset
            });
        }
    }
}

/// The URL of a server's `/ok`, served until the test process ends: an
/// `origin` for a run, which blocks the test's thread. A check that waits for
/// a suspend is skipped on iOS without one.
#[cfg(test)]
pub(crate) fn serve_ok() -> String {
    let (url, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let server = FaultServer::start().await.expect("a server");
                url.send(server.url("/ok")).expect("a test");
                std::future::pending::<()>().await;
            });
    });
    started.recv().expect("a server")
}
