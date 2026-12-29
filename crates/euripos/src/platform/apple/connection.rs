//! TCP connections through Network.framework's `nw_connection`, as the byte
//! stream hyper runs HTTP over (docs/adr/0003-apple-network-framework.md).
//!
//! The connection is made by name: Network.framework resolves the host,
//! races its addresses, and brings up VPN On Demand where the system asks
//! for it. TLS runs over the stream in `crate::tls`, as on every platform.

use std::ffi::{CString, c_void};
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use block2::RcBlock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use super::path::endpoint_address;
use super::{NwError, Owned, ffi, queue, with_autorelease_pool};
use crate::platform::{ConnectionPath, Held, PathState, RoundTrip};
use crate::{Error, ErrorKind};

/// The most one receive asks for.
const RECEIVE_MAX: u32 = 64 * 1024;

/// How many bytes may be handed to Network.framework and not yet reported
/// sent before a write waits. Network.framework buffers whatever it is given,
/// so this is the stream's back-pressure.
const SEND_WINDOW: usize = 256 * 1024;

/// Connect to `host` (a name or an IP address) on `port`, and wait until the
/// connection is ready.
///
/// A connection Network.framework cannot make now fails as
/// [`ErrorKind::Connect`] with the reason it gave, except one that waits for
/// what [`is_held`] names: that one goes on, and `held` is told the reason.
/// Dropping the future cancels the connection.
pub(crate) async fn connect(host: &str, port: u16, held: &Held) -> Result<Stream, Error> {
    // It leaves a string autoreleased (docs/design/network-context.md, "Apple
    // monitor").
    let mut stream = with_autorelease_pool(|| Stream::open(host, port))
        .map_err(|error| Error::with_source(ErrorKind::Connect, error))?;
    let mut told = None;
    poll_fn(|cx| {
        let ready = stream.poll_ready(cx);
        let reason = stream.shared.lock().held;
        if reason != told {
            told = reason;
            held.set(reason.map(NwError::to_io));
        }
        ready
    })
    .await
    .map_err(|error| Error::with_source(ErrorKind::Connect, error))?;
    stream.transfers.report = stream.new_report();
    Ok(stream)
}

/// Network.framework's smoothed round-trip time to the peer of `stream`, in
/// whole milliseconds (docs/design/estimator.md).
///
/// It is collected on the queue every connection shares: this is pending until
/// then, and the stream wakes its reader. `None` before Network.framework has
/// measured one or while it is below a millisecond, and for a peer on this
/// host, such as a local proxy: the time to it says nothing about the network.
pub(crate) fn round_trip_time(stream: &mut Stream) -> Poll<Option<RoundTrip>> {
    let measured = stream.transfers.collecting
        || stream
            .peer_addr()
            .is_ok_and(|peer| !peer.ip().to_canonical().is_loopback());
    if !measured {
        return Poll::Ready(None);
    }
    let transfer = ready!(stream.poll_transfer());
    Poll::Ready(transfer.and_then(|transfer| stream.transfers.take(transfer)))
}

/// What Network.framework says of the path `stream` was made on from here on:
/// whether it is viable, and whether a better one appeared.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is every platform's; the others report nothing"
)]
pub(crate) fn connection_path(stream: &Stream) -> Option<ConnectionPath> {
    Some(ConnectionPath::new(stream.shared.path.subscribe()))
}

/// A TCP connection made by Network.framework, read and written through
/// tokio's I/O traits. Dropping it cancels the connection.
pub(crate) struct Stream {
    connection: Owned,
    shared: Arc<Shared>,
    /// What every receive calls when it completes.
    on_received: ReceiveBlock,
    /// The received bytes being read.
    reading: Option<Mapped>,
    transfers: Transfers,
}

/// What a connection's data transfer reports have said so far.
#[derive(Default)]
struct Transfers {
    /// Covers what was transferred since the last one was collected. `None`
    /// where Network.framework made none.
    report: Option<Owned>,
    /// One is being collected, and leaves its values in [`State::transfer`].
    collecting: bool,
    /// The last round-trip time reported.
    rtt: Duration,
    /// How many reports showed a new measurement of it.
    measured: u64,
}

/// The values of one collected report.
#[derive(Debug, Clone, Copy)]
struct Transfer {
    /// The transport's smoothed round-trip time, zero where there is none.
    rtt: Duration,
    /// Transport bytes sent while the report ran.
    sent: u64,
}

impl Transfer {
    /// The values of `report`.
    ///
    /// # Safety
    ///
    /// `report` is a live `nw_data_transfer_report_t`.
    unsafe fn of(report: ffi::nw_data_transfer_report_t) -> Self {
        /// The only path of a connection without Multipath TCP.
        const PATH: u32 = 0;
        // SAFETY: the report is live, and the path is read only where the
        // report has it.
        let (rtt, sent) = unsafe {
            if ffi::nw_data_transfer_report_get_path_count(report) == 0 {
                (0, 0)
            } else {
                (
                    ffi::nw_data_transfer_report_get_transport_smoothed_rtt_milliseconds(
                        report, PATH,
                    ),
                    ffi::nw_data_transfer_report_get_sent_transport_byte_count(report, PATH),
                )
            }
        };
        Self {
            rtt: Duration::from_millis(rtt),
            sent,
        }
    }
}

impl Transfers {
    /// Takes in a report's values.
    ///
    /// Only an acknowledgement of sent bytes measures a round trip, and no
    /// report tells of one. So a report during which none were sent repeats
    /// the measurement before it, unless its time is another one: what was
    /// sent before it can be acknowledged during it.
    fn take(&mut self, transfer: Transfer) -> Option<RoundTrip> {
        let known = !transfer.rtt.is_zero();
        if transfer.sent > 0 || known && transfer.rtt != self.rtt {
            self.measured += 1;
        }
        if !known {
            return None;
        }
        self.rtt = transfer.rtt;
        Some(RoundTrip {
            time: transfer.rtt,
            acked: self.measured,
        })
    }
}

/// The completion of a receive, made once and used for each of the
/// connection's receives.
struct ReceiveBlock(
    RcBlock<dyn Fn(ffi::dispatch_data_t, ffi::nw_content_context_t, ffi::CBool, ffi::nw_error_t)>,
);

// SAFETY: a block's reference count is atomic, and this one captures only an
// `Arc<Shared>`, which may be used and dropped on any thread.
unsafe impl Send for ReceiveBlock {}
// SAFETY: as above; the block only locks what it captured.
unsafe impl Sync for ReceiveBlock {}

/// What the connection's callbacks share with the stream.
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    path: watch::Sender<PathState>,
}

#[derive(Default)]
struct State {
    /// `Some` once the connection is ready, or failed before it was.
    ready: Option<Result<(), NwError>>,
    /// Why the connection waits, while it is held ([`is_held`]).
    held: Option<NwError>,
    /// Woken when `ready` or `held` is set.
    ready_waker: Option<Waker>,

    /// What the last receive brought, until a read takes it.
    received: Option<Data>,
    /// A receive is outstanding.
    receiving: bool,
    /// The peer closed its side.
    eof: bool,
    read_error: Option<NwError>,
    read_waker: Option<Waker>,
    /// What the last collected report said, until it is taken.
    transfer: Option<Transfer>,

    /// Bytes handed to Network.framework whose send has not completed.
    unsent: usize,
    write_error: Option<NwError>,
    /// The final send (FIN) was made, and whether it completed.
    shutdown: Option<bool>,
    write_waker: Option<Waker>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// Wake every task waiting on the connection.
    fn wake_all(&mut self) {
        for waker in [
            self.ready_waker.take(),
            self.read_waker.take(),
            self.write_waker.take(),
        ]
        .into_iter()
        .flatten()
        {
            waker.wake();
        }
    }
}

impl Stream {
    /// Create and start a connection to `host` and `port`, over TCP with
    /// Network.framework's defaults, without its TLS, and preferring no
    /// system proxy.
    fn open(host: &str, port: u16) -> io::Result<Self> {
        let host = CString::new(host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the host holds a NUL"))?;
        let port = CString::new(port.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the port holds a NUL"))?;
        // SAFETY: both strings are NUL-terminated and outlive the call; the
        // two configuration blocks are Network.framework's own constants.
        let (endpoint, parameters) = unsafe {
            (
                Owned::new(ffi::nw_endpoint_create_host(host.as_ptr(), port.as_ptr())),
                Owned::new(ffi::nw_parameters_create_secure_tcp(
                    ffi::_nw_parameters_configure_protocol_disable,
                    ffi::_nw_parameters_configure_protocol_default_configuration,
                )),
            )
        };
        let (Some(endpoint), Some(parameters)) = (endpoint, parameters) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Network.framework rejected the host or the parameters",
            ));
        };
        // Proxies are the client's own concern (#49): it reads the system
        // proxy itself and connects to the proxy it chose (`proxy::routes`),
        // so Network.framework must not proxy the connection again.
        // SAFETY: the parameters are live.
        unsafe { ffi::nw_parameters_set_prefer_no_proxy(parameters.0, true) };
        // SAFETY: the endpoint and parameters are live; the connection
        // keeps its own references to them.
        let connection = Owned::new(unsafe { ffi::nw_connection_create(endpoint.0, parameters.0) })
            .ok_or_else(|| io::Error::other("Network.framework made no connection"))?;
        let shared = Arc::new(Shared::default());
        #[cfg(test)]
        OPENED.with_borrow_mut(|opened| opened.push(Arc::downgrade(&shared)));
        let handler = {
            let shared = shared.clone();
            // SAFETY: the connection is live; the reference taken is the
            // handler's, which gives it up at the connection's last state, so
            // that the two do not keep each other.
            let connection = Mutex::new(Owned::new(unsafe { ffi::nw_retain(connection.0) }));
            RcBlock::new(move |state: u32, error: ffi::nw_error_t| {
                // SAFETY: the error is null or live for the call.
                let error = unsafe { NwError::from_raw(error) };
                let mut own = connection.lock().unwrap_or_else(PoisonError::into_inner);
                let held = state == ffi::NW_CONNECTION_STATE_WAITING
                    && own.as_ref().is_some_and(waits_to_be_let);
                let last = own.take_if(|_| state == ffi::NW_CONNECTION_STATE_CANCELLED);
                drop(own);
                on_state(&shared, state, error, held);
                // After the lock, which goes with the connection.
                drop(last);
            })
        };
        let on_viability = {
            let shared = shared.clone();
            RcBlock::new(move |viable: ffi::CBool| on_viability(&shared, viable != 0))
        };
        let on_better_path = {
            let shared = shared.clone();
            RcBlock::new(move |available: ffi::CBool| on_better_path(&shared, available != 0))
        };
        // SAFETY: the connection is live; each handler is copied by its call,
        // and the queue lives as long as the process.
        unsafe {
            ffi::nw_connection_set_queue(connection.0, queue());
            ffi::nw_connection_set_state_changed_handler(connection.0, &handler);
            ffi::nw_connection_set_viability_changed_handler(connection.0, &on_viability);
            ffi::nw_connection_set_better_path_available_handler(connection.0, &on_better_path);
            ffi::nw_connection_start(connection.0);
        }
        let on_received = ReceiveBlock::new(shared.clone());
        Ok(Self {
            connection,
            shared,
            on_received,
            reading: None,
            transfers: Transfers::default(),
        })
    }

    /// Ready once the connection is, or has failed.
    fn poll_ready(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        if let Some(result) = state.ready {
            return Poll::Ready(result.map_err(NwError::to_io));
        }
        state.ready_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// The address and port the connection sends to, by the name a socket's
    /// has on the other platforms. It has no IPv6 zone. Fails once the
    /// connection is over, or where Network.framework names no address.
    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        // SAFETY: the connection is live, and each copied object is owned here
        // and live for the calls it is given to.
        let peer = unsafe {
            Owned::new(ffi::nw_connection_copy_current_path(self.connection.0))
                .and_then(|path| Owned::new(ffi::nw_path_copy_effective_remote_endpoint(path.0)))
                .and_then(|peer| {
                    let address = endpoint_address(peer.0)?;
                    Some(SocketAddr::new(address, ffi::nw_endpoint_get_port(peer.0)))
                })
        };
        peer.ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// A report of what the connection transfers from now on.
    fn new_report(&self) -> Option<Owned> {
        // SAFETY: the connection is live; the report returned is owned here.
        Owned::new(unsafe { ffi::nw_connection_create_new_data_transfer_report(self.connection.0) })
    }

    /// Collects the report that is running and starts the next one. Ready once
    /// the values are in, for which the task that waits to read is woken.
    fn poll_transfer(&mut self) -> Poll<Option<Transfer>> {
        if !self.transfers.collecting {
            let next = self.new_report();
            let Some(report) = std::mem::replace(&mut self.transfers.report, next) else {
                return Poll::Ready(None);
            };
            let shared = self.shared.clone();
            let collected = RcBlock::new(move |report: ffi::nw_data_transfer_report_t| {
                // SAFETY: the report is live for the call.
                let transfer = unsafe { Transfer::of(report) };
                let mut state = shared.lock();
                state.transfer = Some(transfer);
                // The waker stays: a receive may be outstanding.
                if let Some(waker) = &state.read_waker {
                    waker.wake_by_ref();
                }
            });
            // SAFETY: the report is live, and Network.framework keeps it until
            // it is collected; the block is copied by the call and called
            // once, also where the connection ends first; the queue lives as
            // long as the process.
            unsafe { ffi::nw_data_transfer_report_collect(report.0, queue(), &collected) };
            self.transfers.collecting = true;
        }
        let Some(transfer) = self.shared.lock().transfer.take() else {
            return Poll::Pending;
        };
        self.transfers.collecting = false;
        Poll::Ready(Some(transfer))
    }

    /// Ask for the next bytes the peer sends.
    fn receive(&self) {
        // SAFETY: the connection is live; the completion is retained by the
        // call and called once for it.
        unsafe {
            ffi::nw_connection_receive(self.connection.0, 1, RECEIVE_MAX, &self.on_received.0);
        }
    }

    /// Send `content`, or the end of the stream where it is null.
    ///
    /// # Safety
    ///
    /// `content` is null or a live `dispatch_data_t`.
    unsafe fn send(&self, content: ffi::dispatch_data_t, len: usize) {
        let shared = self.shared.clone();
        let fin = content.is_null();
        let completion = RcBlock::new(move |error: ffi::nw_error_t| {
            // SAFETY: the error is null or live for the call.
            let error = unsafe { NwError::from_raw(error) };
            let mut state = shared.lock();
            state.unsent -= len;
            if fin {
                state.shutdown = Some(true);
            }
            if let Some(error) = error {
                state.write_error.get_or_insert(error);
            }
            if let Some(waker) = state.write_waker.take() {
                waker.wake();
            }
        });
        // SAFETY: the connection is live and `content` is null or live, per
        // the contract; the contexts are Network.framework's constants; the
        // completion is copied by the call and called once.
        unsafe {
            let message = if fin {
                ffi::_nw_content_context_final_send
            } else {
                ffi::_nw_content_context_default_stream
            };
            ffi::nw_connection_send(self.connection.0, content, message, fin, &completion);
        }
    }
}

/// Whether a connection that waits is only held: the system is about to make
/// its path usable, or asks the user to. `status` and `reason` are its path's.
///
/// - The user has not allowed the local network, and may be looking at the
///   system's question. A refusal reads the same (Apple TN3179).
/// - The path is satisfiable: the attempt itself brings it up, as it does a
///   VPN On Demand.
///
/// Every other wait, as for a server that refuses or for any network at all,
/// may last for good (docs/adr/0003-apple-network-framework.md, "Connections
/// that wait").
fn is_held(status: u32, reason: u32) -> bool {
    status == ffi::NW_PATH_STATUS_SATISFIABLE
        || status != ffi::NW_PATH_STATUS_SATISFIED
            && reason == ffi::NW_PATH_UNSATISFIED_REASON_LOCAL_NETWORK_DENIED
}

/// Whether `connection`, which waits, [`is_held`].
fn waits_to_be_let(connection: &Owned) -> bool {
    // SAFETY: the connection is live, and the copied path is owned here and
    // live for both calls.
    unsafe {
        Owned::new(ffi::nw_connection_copy_current_path(connection.0)).is_some_and(|path| {
            is_held(
                ffi::nw_path_get_status(path.0),
                ffi::nw_path_get_unsatisfied_reason(path.0),
            )
        })
    }
}

/// Record a state the connection entered; `held` when it waits and
/// [`is_held`].
fn on_state(shared: &Shared, state: u32, error: Option<NwError>, held: bool) {
    let mut guard = shared.lock();
    guard.held = None;
    match state {
        ffi::NW_CONNECTION_STATE_READY => {
            guard.ready.get_or_insert(Ok(()));
        }
        // Network.framework tries again by itself once the path changes.
        ffi::NW_CONNECTION_STATE_WAITING if held => {
            guard.held = Some(error.unwrap_or(NwError::posix(libc::ENETDOWN)));
        }
        ffi::NW_CONNECTION_STATE_PREPARING => {}
        // It would here too, but nothing says that the path will change; a
        // request fails now instead, and the caller retries.
        ffi::NW_CONNECTION_STATE_WAITING
        | ffi::NW_CONNECTION_STATE_FAILED
        | ffi::NW_CONNECTION_STATE_CANCELLED => {
            // After it was ready, the outstanding sends and receives
            // complete with the error themselves.
            let error = error.unwrap_or(NwError::posix(libc::ECANCELED));
            guard.ready.get_or_insert(Err(error));
        }
        _ => return,
    }
    guard.wake_all();
}

/// Record whether the connection can send and receive. It cannot before it is
/// ready, which says nothing about its path.
fn on_viability(shared: &Shared, viable: bool) {
    if viable || matches!(shared.lock().ready, Some(Ok(()))) {
        shared.path.send_modify(|path| path.set_viable(viable));
    }
}

/// Record that a better path than the connection's appeared. One that goes
/// away again changes nothing.
fn on_better_path(shared: &Shared, available: bool) {
    if available {
        shared.path.send_modify(PathState::better_path);
    }
}

impl ReceiveBlock {
    /// Records in `shared` what a receive brought. It copies no bytes: it
    /// runs on the queue every connection shares.
    fn new(shared: Arc<Shared>) -> Self {
        Self(RcBlock::new(
            move |content: ffi::dispatch_data_t,
                  _context: ffi::nw_content_context_t,
                  is_complete: ffi::CBool,
                  error: ffi::nw_error_t| {
                // SAFETY: each is null or live for the call.
                let (content, error) = unsafe { (Data::retain(content), NwError::from_raw(error)) };
                let mut state = shared.lock();
                state.receiving = false;
                state.received = content;
                // On a TCP stream the content completes when the peer closes
                // its side; Network.framework may instead report that as
                // `ENODATA`.
                match error {
                    Some(error) if error == NwError::posix(libc::ENODATA) => state.eof = true,
                    Some(error) => state.read_error = Some(error),
                    None if is_complete != 0 => state.eof = true,
                    None => {}
                }
                if let Some(waker) = state.read_waker.take() {
                    waker.wake();
                }
            },
        ))
    }
}

#[cfg(test)]
thread_local! {
    /// The connections this thread opened.
    static OPENED: std::cell::RefCell<Vec<std::sync::Weak<Shared>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Blocks a current-thread runtime's thread, from inside it, until a close the
/// kernel has acknowledged has also reached the connection's task: every
/// connection the thread opened and still has is idle, and its peer closed it.
///
/// Network.framework reports the close on a thread of its own some time after
/// the kernel has it. The report is recorded and the task woken under one
/// lock, so once the record is seen here the task is due to run. That some
/// task is due proves nothing: a report on the connection's path wakes the
/// same one.
#[cfg(test)]
pub(crate) fn block_until_close_is_delivered() {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !close_is_delivered() {
        let now = std::time::Instant::now();
        assert!(now < deadline, "the close was not delivered");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether the receive each connection of this thread keeps outstanding while
/// it is idle has completed. It brings the end of the stream or, where the
/// peer says something as it closes (an HTTP/2 `GOAWAY`), those bytes: the end
/// then comes with a later receive, which only the blocked task can ask for.
#[cfg(test)]
fn close_is_delivered() -> bool {
    let opened: Vec<_> =
        OPENED.with_borrow(|opened| opened.iter().filter_map(std::sync::Weak::upgrade).collect());
    assert!(!opened.is_empty(), "this thread has no connection");
    opened.iter().all(|shared| {
        let state = shared.lock();
        state.eof || state.read_error.is_some() || state.received.is_some()
    })
}

/// An owned reference to a dispatch data object, released on drop.
struct Data(ffi::dispatch_data_t);

// SAFETY: a dispatch data object is immutable and its reference count is
// atomic, so any thread may read and release it.
unsafe impl Send for Data {}
// SAFETY: as above.
unsafe impl Sync for Data {}

impl Data {
    /// A reference of its own to `data`, or `None` where it is null.
    ///
    /// # Safety
    ///
    /// `data` is null or a live `dispatch_data_t`.
    unsafe fn retain(data: ffi::dispatch_data_t) -> Option<Self> {
        if data.is_null() {
            return None;
        }
        // SAFETY: `data` is live; the reference taken is released on drop.
        unsafe { ffi::dispatch_retain(data) };
        Some(Self(data))
    }

    /// The bytes of `pieces` up to `len` of them, copied into one object.
    /// `None` where there is no memory for them.
    fn gather(pieces: &[IoSlice<'_>], len: usize) -> Option<Self> {
        // SAFETY: a plain allocation, checked below.
        let buffer = unsafe { libc::malloc(len) }.cast::<u8>();
        if buffer.is_null() {
            return None;
        }
        let mut filled = 0;
        for piece in pieces {
            let n = piece.len().min(len - filled);
            // SAFETY: `piece` is readable for `n` bytes, and the new buffer
            // is writable for the `len - filled >= n` from `filled` on.
            unsafe { std::ptr::copy_nonoverlapping(piece.as_ptr(), buffer.add(filled), n) };
            filled += n;
        }
        debug_assert_eq!(filled, len, "the pieces hold `len` bytes");
        // SAFETY: the buffer came from `malloc`, holds `filled` initialised
        // bytes, and is the object's from here on, which frees it.
        let data = unsafe {
            ffi::dispatch_data_create(
                buffer.cast(),
                filled,
                std::ptr::null_mut(),
                ffi::_dispatch_data_destructor_free,
            )
        };
        (!data.is_null()).then_some(Self(data))
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        // SAFETY: `self` holds one reference, released once.
        unsafe { ffi::dispatch_release(self.0) }
    }
}

/// Received bytes in contiguous memory, from `read_at` on not yet read.
struct Mapped {
    /// Keeps `bytes` valid.
    _map: Data,
    bytes: *const u8,
    len: usize,
    read_at: usize,
}

// SAFETY: the bytes belong to the immutable object `_map` holds.
unsafe impl Send for Mapped {}
// SAFETY: as above.
unsafe impl Sync for Mapped {}

impl Mapped {
    /// `data` in contiguous memory, which copies only where `data` is not.
    /// `None` where it is empty.
    fn new(data: &Data) -> Option<Self> {
        let mut bytes: *const c_void = std::ptr::null();
        let mut len = 0;
        // SAFETY: `data` is live; the call returns a reference of its own.
        let map = unsafe { ffi::dispatch_data_create_map(data.0, &raw mut bytes, &raw mut len) };
        if map.is_null() {
            return None;
        }
        let map = Data(map);
        (!bytes.is_null() && len > 0).then_some(Self {
            _map: map,
            bytes: bytes.cast(),
            len,
            read_at: 0,
        })
    }

    fn unread(&self) -> &[u8] {
        // SAFETY: `_map` keeps `len` bytes readable at `bytes`.
        let bytes = unsafe { std::slice::from_raw_parts(self.bytes, self.len) };
        &bytes[self.read_at..]
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.reading.is_none() {
            // The lock is released before the bytes are mapped or copied.
            let received = this.shared.lock().received.take();
            this.reading = received.as_ref().and_then(Mapped::new);
        }
        if let Some(reading) = &mut this.reading {
            let unread = reading.unread();
            let n = unread.len().min(buf.remaining());
            buf.put_slice(&unread[..n]);
            reading.read_at += n;
            if reading.read_at == reading.len {
                this.reading = None;
            }
            return Poll::Ready(Ok(()));
        }
        let mut state = this.shared.lock();
        // A receive may have completed since the lock was released.
        if state.received.is_some() {
            drop(state);
            return Pin::new(this).poll_read(cx, buf);
        }
        if let Some(error) = state.read_error {
            return Poll::Ready(Err(error.to_io()));
        }
        if state.eof {
            return Poll::Ready(Ok(()));
        }
        state.read_waker = Some(cx.waker().clone());
        if !state.receiving {
            state.receiving = true;
            drop(state);
            this.receive();
        }
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        if let Some(error) = state.write_error {
            return Poll::Ready(Err(error.to_io()));
        }
        if state.shutdown.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = bufs
            .iter()
            .fold(0, |len: usize, buf| len.saturating_add(buf.len()))
            .min(SEND_WINDOW);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        if state.unsent >= SEND_WINDOW {
            state.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.unsent += len;
        drop(state);
        let Some(content) = Data::gather(bufs, len) else {
            this.shared.lock().unsent -= len;
            return Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()));
        };
        // SAFETY: `content` is live for the call; the send keeps its own
        // reference.
        unsafe { this.send(content.0, len) };
        Poll::Ready(Ok(len))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    /// Ready at once, as a socket's is: every byte written is already
    /// Network.framework's, which sends it unasked. [`SEND_WINDOW`] bounds
    /// what it holds, and a shutdown waits for all of it. A send that failed
    /// fails the next write, flush or shutdown.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.shared.lock().write_error {
            Some(error) => Poll::Ready(Err(error.to_io())),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        if let Some(error) = state.write_error {
            return Poll::Ready(Err(error.to_io()));
        }
        match state.shutdown {
            Some(true) => return Poll::Ready(Ok(())),
            Some(false) => {}
            // Everything written goes out before the end of the stream.
            None if state.unsent > 0 => {}
            None => {
                state.shutdown = Some(false);
                drop(state);
                // SAFETY: a null content sends the end of the stream.
                unsafe { this.send(std::ptr::null_mut(), 0) };
                state = this.shared.lock();
                if state.shutdown == Some(true) {
                    return Poll::Ready(Ok(()));
                }
            }
        }
        state.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: the connection is live until `self.connection` drops after
        // this. Cancelling completes every outstanding callback, which hold
        // only `Shared`.
        unsafe { ffi::nw_connection_cancel(self.connection.0) }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::future::poll_fn;
    use std::io::IoSlice;
    use std::pin::Pin;
    use std::sync::{Arc, Weak};
    use std::task::Poll;
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        ConnectionPath, Held, NwError, SEND_WINDOW, Shared, Stream, Transfer, Transfers,
        block_until_close_is_delivered, close_is_delivered, connect, connection_path, ffi, is_held,
        on_better_path, on_state, on_viability, round_trip_time,
    };
    use crate::ErrorKind;

    /// Bounds each test: a connection that never becomes ready fails here.
    const BOUND: Duration = Duration::from_secs(30);

    /// A connection over loopback, and the peer's end of it.
    async fn connected() -> (Stream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        (stream, peer)
    }

    /// Write until a write waits, and return how many bytes were taken.
    ///
    /// A write that only a busy machine delays for so long also ends this,
    /// which the callers allow for.
    async fn fill(stream: &mut Stream) -> usize {
        /// Far more than the send window and the system's buffers hold.
        const LIMIT: usize = 64 * 1024 * 1024;
        let block = vec![7; 64 * 1024];
        let mut taken = 0;
        while let Ok(written) =
            tokio::time::timeout(Duration::from_secs(1), stream.write(&block)).await
        {
            taken += written.unwrap();
            assert!(taken < LIMIT, "nothing is read, and no write waits");
        }
        taken
    }

    /// Wait until Network.framework has let go of a dropped stream's
    /// callbacks, which hold `shared`. It keeps those of a connection that
    /// is not cancelled.
    async fn released(shared: Weak<Shared>) {
        tokio::time::timeout(BOUND, async {
            while shared.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the callbacks are released");
    }

    // The address is for documentation (RFC 5737): nothing there answers. On
    // a machine with no route to it, the connection waits for one, which
    // dropping it ends as well.
    #[tokio::test]
    async fn dropping_a_connect_in_progress_cancels_it() {
        let stream = Stream::open("192.0.2.1", 80).unwrap();
        let shared = Arc::downgrade(&stream.shared);
        poll_fn(|cx| {
            let ready = matches!(stream.poll_ready(cx), Poll::Ready(Ok(())));
            assert!(!ready, "nothing answers at the address");
            Poll::Ready(())
        })
        .await;
        drop(stream);
        released(shared).await;
    }

    #[tokio::test]
    async fn dropping_a_stream_with_a_read_pending_closes_the_connection() {
        let (mut stream, mut peer) = connected().await;
        let shared = Arc::downgrade(&stream.shared);
        poll_fn(|cx| {
            let mut byte = [0; 1];
            let read = Pin::new(&mut stream).poll_read(cx, &mut ReadBuf::new(&mut byte));
            assert!(read.is_pending(), "the peer sent nothing");
            Poll::Ready(())
        })
        .await;
        drop(stream);
        // The peer sees the connection end, by a close or a reset.
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(BOUND, peer.read_to_end(&mut rest))
            .await
            .expect("the connection ends");
        assert_eq!(rest, b"");
        released(shared).await;
    }

    #[tokio::test]
    async fn dropping_a_stream_with_a_write_pending_closes_the_connection() {
        let (mut stream, mut peer) = connected().await;
        let shared = Arc::downgrade(&stream.shared);
        fill(&mut stream).await;
        drop(stream);
        // What was sent before the drop may still arrive; then it ends.
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(BOUND, peer.read_to_end(&mut rest))
            .await
            .expect("the connection ends");
        released(shared).await;
    }

    #[tokio::test]
    async fn a_peer_that_does_not_read_holds_writes_back_until_it_does() {
        let (mut stream, mut peer) = connected().await;
        let taken = fill(&mut stream).await;
        let more = vec![7; 2 * SEND_WINDOW];
        let mut got = Vec::new();
        tokio::time::timeout(BOUND, async {
            let write = async {
                stream.write_all(&more).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let ((), read) = tokio::join!(write, peer.read_to_end(&mut got));
            read.unwrap();
        })
        .await
        .expect("a write that waited goes on once the peer reads");
        assert_eq!(got.len(), taken + more.len());
    }

    // The peer closes its side while the client's writes wait for it to
    // read, and it reads only once the client has seen that end.
    #[tokio::test]
    async fn a_peer_that_closes_its_side_first_still_gets_what_is_written() {
        let (stream, mut peer) = connected().await;
        let sent = vec![7; 8 * 1024 * 1024];
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (ended, end) = tokio::sync::oneshot::channel();
        let read = async {
            let mut answer = Vec::new();
            reader.read_to_end(&mut answer).await.unwrap();
            ended.send(()).unwrap();
            answer
        };
        let write = async {
            writer.write_all(&sent).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let serve = async {
            peer.write_all(b"early").await.unwrap();
            peer.shutdown().await.unwrap();
            end.await.unwrap();
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            got
        };
        let (answer, (), got) =
            tokio::time::timeout(BOUND, async { tokio::join!(read, write, serve) })
                .await
                .unwrap();
        assert_eq!(answer, b"early");
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
    }

    #[tokio::test]
    async fn a_connection_over_loopback_stays_on_its_path() {
        let (mut stream, mut peer) = connected().await;
        let path = connection_path(&stream).unwrap();
        let mut byte = [0; 1];
        tokio::time::timeout(BOUND, async {
            stream.write_all(b"!").await.unwrap();
            peer.read_exact(&mut byte).await.unwrap();
            path.clone().viable(true).await;
        })
        .await
        .unwrap();
        assert!(!path.is_left(), "{path:?}");
    }

    /// A report on the path wakes a task from Network.framework's thread, as
    /// the peer's close does, and is not taken for it.
    #[tokio::test]
    async fn only_the_close_ends_the_wait_for_it() {
        let (mut stream, peer) = connected().await;
        let shared = stream.shared.clone();
        let lost = tokio::spawn(connection_path(&stream).unwrap().viable(false));
        let read = tokio::spawn(async move { stream.read(&mut [0; 1]).await });
        while !shared.lock().receiving {
            tokio::task::yield_now().await;
        }
        std::thread::scope(|scope| scope.spawn(|| on_viability(&shared, true)).join()).unwrap();
        let runtime = tokio::runtime::Handle::current().metrics();
        assert!(runtime.global_queue_depth() > 0, "the report woke no task");
        assert!(!close_is_delivered(), "the peer has not closed");
        drop(peer);
        block_until_close_is_delivered();
        assert!(shared.lock().eof);
        assert_eq!(read.await.unwrap().unwrap(), 0);
        lost.abort();
    }

    /// Collects the values of the running report as a reader with nothing to
    /// read does: only the report wakes it.
    async fn collected(stream: &mut Stream) -> Transfer {
        let transfer = poll_fn(|cx| {
            let mut byte = [0; 1];
            let read = Pin::new(&mut *stream).poll_read(cx, &mut ReadBuf::new(&mut byte));
            assert!(read.is_pending(), "the peer sent nothing");
            stream.poll_transfer()
        });
        tokio::time::timeout(BOUND, transfer)
            .await
            .expect("the report wakes the reader")
            .expect("a report was running")
    }

    // Loopback's round-trip time is below the millisecond the reports count
    // in, so its value is only bounded.
    #[tokio::test]
    async fn each_report_covers_what_was_sent_since_the_one_before() {
        let (mut stream, mut peer) = connected().await;
        let mut buffer = [0; 5];
        for _ in 0..2 {
            stream.write_all(b"hello").await.unwrap();
            peer.read_exact(&mut buffer).await.unwrap();
            peer.write_all(b"hello").await.unwrap();
            stream.read_exact(&mut buffer).await.unwrap();
            let sent = collected(&mut stream).await;
            assert!(sent.sent >= 5, "{sent:?}");
            assert!(sent.rtt < BOUND, "{sent:?}");
            let idle = collected(&mut stream).await;
            assert_eq!(idle.sent, 0, "{idle:?}");
        }
    }

    #[tokio::test]
    async fn a_peer_on_this_host_has_no_round_trip_time() {
        let (mut stream, peer) = connected().await;
        assert_eq!(stream.peer_addr().unwrap(), peer.local_addr().unwrap());
        assert_eq!(round_trip_time(&mut stream), Poll::Ready(None));
        assert!(!stream.transfers.collecting);
    }

    /// Reads a connection's round-trip time, one step at a time: `step` is
    /// told of each before it is made. For the check for missing autorelease
    /// pools (`platform::apple::tests::pools`).
    #[cfg(target_os = "macos")]
    pub(crate) async fn read_a_round_trip_time(step: fn(&str)) {
        step("connect to an address");
        let (mut stream, _peer) = connected().await;
        step("read the peer's address");
        assert!(stream.peer_addr().is_ok());
        step("read the peer's address again");
        assert!(stream.peer_addr().is_ok());
        step("ask for the round-trip time");
        assert_eq!(round_trip_time(&mut stream), Poll::Ready(None));
        // What it goes on to do for a peer on another host.
        step("collect a report");
        collected(&mut stream).await;
        step("drop the connection");
        drop(stream);
    }

    /// Opens a connection to an address and one to a name, as [`connect`]
    /// does but with no autorelease pool, one step at a time as above.
    #[cfg(target_os = "macos")]
    pub(crate) fn open_with_no_pool(step: fn(&str)) {
        for (host, kind) in [("127.0.0.1", "an address"), ("localhost", "a name")] {
            step(&format!("make an endpoint of {kind}"));
            let name = std::ffi::CString::new(host).unwrap();
            // SAFETY: both strings are NUL-terminated and outlive the call;
            // the endpoint returned is owned here.
            let endpoint = super::Owned::new(unsafe {
                ffi::nw_endpoint_create_host(name.as_ptr(), c"9".as_ptr())
            });
            assert!(endpoint.is_some());
            drop(endpoint);
            step(&format!("open a connection to {kind}"));
            let stream = Stream::open(host, 9).unwrap();
            step(&format!("drop the connection to {kind}"));
            drop(stream);
        }
    }

    #[tokio::test]
    async fn dropping_a_stream_whose_report_is_being_collected_releases_it() {
        let (mut stream, _peer) = connected().await;
        let shared = Arc::downgrade(&stream.shared);
        let _ = stream.poll_transfer();
        drop(stream);
        released(shared).await;
    }

    #[test]
    fn only_a_report_with_bytes_sent_or_another_time_is_a_new_measurement() {
        let mut transfers = Transfers::default();
        let mut take = |rtt, sent| {
            let rtt = Duration::from_millis(rtt);
            let taken = transfers.take(Transfer { rtt, sent })?;
            assert_eq!(taken.time, rtt);
            Some(taken.acked)
        };
        assert_eq!(take(0, 0), None, "nothing is measured yet");
        let first = take(40, 0).expect("the handshake's");
        assert_eq!(take(40, 0), Some(first), "nothing was sent");
        let second = take(40, 9).expect("a time");
        assert_ne!(second, first, "the same time, measured again");
        let third = take(41, 0).expect("a time");
        assert_ne!(third, second, "acknowledged during the report");
        // Below a millisecond there is no time to give.
        assert_eq!(take(0, 9), None);
        assert_ne!(take(41, 0), Some(third), "measured in between");
    }

    /// For a person at a Mac (docs/design/estimator.md, "Validated by"):
    /// prints what the reports say of a connection to a server far away, next
    /// to which `ping` can be read.
    #[tokio::test]
    #[ignore = "needs a real network, and a person who compares it with ping"]
    async fn a_connection_over_a_real_network_has_a_round_trip_time() {
        const REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nhost: example.com\r\n\r\n";
        let mut stream = connect("example.com", 80, &Held::default()).await.unwrap();
        println!("connected to {:?}", stream.peer_addr().unwrap());
        for _ in 0..5 {
            stream.write_all(REQUEST).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let start = std::time::Instant::now();
            let answered = collected(&mut stream).await;
            println!("answered: {answered:?}, collected in {:?}", start.elapsed());
            tokio::time::sleep(Duration::from_secs(1)).await;
            let idle = collected(&mut stream).await;
            println!("a second later: {idle:?}");
            assert!(!answered.rtt.is_zero() && answered.sent > 0);
            assert_eq!(idle.sent, 0);
        }
        let taken = poll_fn(|cx| {
            let mut byte = [0; 1];
            let _ = Pin::new(&mut stream).poll_read(cx, &mut ReadBuf::new(&mut byte));
            round_trip_time(&mut stream)
        })
        .await;
        println!("the estimator is given {taken:?}");
        assert!(taken.is_some());
    }

    /// For a person at a Mac with two networks (docs/design/network-context.md,
    /// "Connections whose own path changes"): prints what the system says of
    /// one connection for a minute.
    #[tokio::test]
    #[ignore = "needs a person who changes the Mac's network while it runs"]
    async fn a_change_of_network_is_reported_on_a_connection() {
        let stream = connect("example.com", 443, &Held::default()).await.unwrap();
        let path = connection_path(&stream).unwrap();
        let mut now = stream.shared.path.subscribe();
        let start = tokio::time::Instant::now();
        println!("connected; change the network now: {:?}", *now.borrow());
        let _ = tokio::time::timeout(Duration::from_secs(60), async {
            while now.changed().await.is_ok() {
                println!("{:?}: {:?}", start.elapsed(), *now.borrow());
            }
        })
        .await;
        assert!(path.is_left(), "nothing was reported");
    }

    // No hosted Mac can lose a connection's path, so the handlers' part is
    // called here as Network.framework would call it.
    #[test]
    fn a_lost_or_a_better_path_is_reported_once_the_connection_is_ready() {
        let shared = Shared::default();
        on_state(&shared, ffi::NW_CONNECTION_STATE_READY, None, false);
        on_viability(&shared, true);
        let path = ConnectionPath::new(shared.path.subscribe());
        on_better_path(&shared, false);
        assert!(!path.is_left());
        on_better_path(&shared, true);
        assert!(path.is_left() && path.is_viable());
        let path = path.in_use();
        assert!(!path.is_left(), "it was put to use after that");
        on_viability(&shared, false);
        assert!(path.is_left() && !path.is_viable());
        on_viability(&shared, true);
        assert!(path.is_left() && path.is_viable());
    }

    #[test]
    fn a_connection_that_is_not_ready_has_not_lost_its_path() {
        let shared = Shared::default();
        let viable = || shared.path.borrow().viable;
        on_viability(&shared, false);
        assert!(viable());
        on_state(&shared, ffi::NW_CONNECTION_STATE_READY, None, false);
        on_viability(&shared, false);
        assert!(!viable());
    }

    #[tokio::test]
    pub(crate) async fn bytes_go_both_ways_and_each_end_sees_the_other_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            // Until the client's end of the stream.
            tcp.read_to_end(&mut request).await.unwrap();
            tcp.write_all(&request).await.unwrap();
            request
        });
        let mut stream = tokio::time::timeout(
            BOUND,
            connect("localhost", address.port(), &Held::default()),
        )
        .await
        .unwrap()
        .unwrap();
        // The address the name resolved to, not the name.
        assert_eq!(stream.peer_addr().unwrap(), address);
        // More than the send window, so a write waits for sends to complete.
        let sent: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();
        stream.write_all(&sent).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        tokio::time::timeout(BOUND, stream.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(server.await.unwrap(), sent);
        assert_eq!(echoed, sent);
    }

    #[tokio::test]
    async fn a_flush_is_ready_while_sends_are_outstanding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .unwrap();
        // Accepted and never read, so sends stop completing.
        let (_tcp, _) = listener.accept().await.unwrap();
        let block = vec![0; 64 * 1024];
        tokio::time::timeout(
            BOUND,
            poll_fn(|cx| {
                while let Poll::Ready(written) = Pin::new(&mut stream).poll_write(cx, &block) {
                    written.unwrap();
                }
                // The send window is full: a write waits, a flush does not.
                assert!(Pin::new(&mut stream).poll_flush(cx).is_ready());
                Poll::Ready(())
            }),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_vectored_write_sends_its_pieces_in_order_up_to_the_window() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            tcp.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .unwrap();
        assert!(stream.is_write_vectored());
        let long: Vec<u8> = (0..251).cycle().take(SEND_WINDOW).collect();
        let pieces = [b"head".as_slice(), b"", &long, b"tail"].map(IoSlice::new);
        assert_eq!(stream.write_vectored(&pieces[..2]).await.unwrap(), 4);
        // The pieces hold eight bytes more than one write takes.
        let n = stream.write_vectored(&pieces).await.unwrap();
        assert_eq!(n, SEND_WINDOW);
        assert_eq!(stream.write_vectored(&[]).await.unwrap(), 0);
        stream.shutdown().await.unwrap();
        let got = tokio::time::timeout(BOUND, server).await.unwrap().unwrap();
        let sent = [b"headhead".as_slice(), &long[..SEND_WINDOW - 4]].concat();
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
    }

    #[tokio::test]
    async fn a_receive_is_read_in_pieces_and_then_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sent: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
        let sending = sent.clone();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(&sending).await.unwrap();
        });
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .unwrap();
        let mut got = Vec::new();
        // No divisor of a receive, so reads end inside and at its end.
        let mut piece = [0; 997];
        loop {
            let n = tokio::time::timeout(BOUND, stream.read(&mut piece))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&piece[..n]);
        }
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_reset_after_ready_fails_reads_then_writes_and_flushes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(b"hello").await.unwrap();
            // A zero linger makes the close a reset rather than a FIN.
            socket2::SockRef::from(&tcp)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            let mut byte = [0; 1];
            // Until the client has read the greeting and asks for more.
            tcp.read_exact(&mut byte).await.unwrap();
            drop(tcp);
        });
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hello");
        stream.write_all(b"!").await.unwrap();
        stream.flush().await.unwrap();
        server.await.unwrap();

        // The receive outstanding when the reset arrives completes with it.
        let mut rest = [0; 1];
        tokio::time::timeout(BOUND, stream.read(&mut rest))
            .await
            .unwrap()
            .unwrap_err();

        // A write after the reset is handed over, and once its send has
        // failed the next write or flush does.
        tokio::time::timeout(BOUND, async {
            while stream.write_all(b"after").await.is_ok() && stream.flush().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        // The loop ends when either fails, so each is asked on its own.
        stream.flush().await.unwrap_err();
        tokio::time::timeout(BOUND, stream.shutdown())
            .await
            .unwrap()
            .unwrap_err();
    }

    #[tokio::test]
    async fn a_refused_connection_fails_as_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = tokio::time::timeout(BOUND, connect("127.0.0.1", port, &Held::default()))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect);
    }

    // Neither the local network alert nor a VPN On Demand can be had on a
    // hosted Mac or in the simulator, so the states and paths are given here
    // as Apple documents them.
    #[test]
    fn only_a_wait_the_system_can_end_holds_a_connection() {
        const NO_REASON: u32 = 0;
        const LOCAL_NETWORK: u32 = ffi::NW_PATH_UNSATISFIED_REASON_LOCAL_NETWORK_DENIED;
        const UNSATISFIED: u32 = 2;
        assert!(is_held(UNSATISFIED, LOCAL_NETWORK));
        assert!(is_held(ffi::NW_PATH_STATUS_SATISFIABLE, NO_REASON));
        // Refused by the server.
        assert!(!is_held(ffi::NW_PATH_STATUS_SATISFIED, NO_REASON));
        // Offline, with cellular or Wi-Fi turned off for the app, or without
        // a VPN that is required.
        for reason in [NO_REASON, 1, 2, 4] {
            assert!(!is_held(UNSATISFIED, reason), "{reason}");
        }
    }

    #[test]
    fn a_held_connection_goes_on_until_it_is_ready_or_waits_for_something_else() {
        let denied = NwError::posix(libc::ENETDOWN);
        let refused = NwError::posix(libc::ECONNREFUSED);
        let held = |shared: &Shared| shared.lock().held;
        for (state, error) in [
            (ffi::NW_CONNECTION_STATE_READY, None),
            (ffi::NW_CONNECTION_STATE_WAITING, Some(refused)),
            (ffi::NW_CONNECTION_STATE_FAILED, Some(refused)),
        ] {
            let shared = Shared::default();
            on_state(
                &shared,
                ffi::NW_CONNECTION_STATE_WAITING,
                Some(denied),
                true,
            );
            assert_eq!(shared.lock().ready, None);
            assert_eq!(held(&shared), Some(denied));
            on_state(&shared, ffi::NW_CONNECTION_STATE_PREPARING, None, false);
            assert_eq!(shared.lock().ready, None);
            assert_eq!(held(&shared), None);
            on_state(&shared, state, error, false);
            assert_eq!(shared.lock().ready, Some(error.map_or(Ok(()), Err)));
        }
    }

    #[tokio::test]
    async fn a_host_with_a_nul_fails_as_connect() {
        let error = connect("local\0host", 80, &Held::default())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect);
    }
}
