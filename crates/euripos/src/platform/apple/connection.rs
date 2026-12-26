//! TCP connections through Network.framework's `nw_connection`, as the byte
//! stream hyper runs HTTP over (docs/adr/0003-apple-network-framework.md).
//!
//! The connection is made by name: Network.framework resolves the host,
//! races its addresses, and brings up VPN On Demand where the system asks
//! for it. TLS runs over the stream in `crate::tls`, as on every platform.

use std::ffi::{CString, c_void};
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use block2::RcBlock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{NwError, Owned, ffi, queue};
use crate::{Error, ErrorKind};
#[cfg(test)]
use comparison::Before;

/// The most one receive asks for.
const RECEIVE_MAX: u32 = 64 * 1024;

/// How many bytes may be handed to Network.framework and not yet reported
/// sent before a write waits. Network.framework buffers whatever it is given,
/// so this is the stream's back-pressure.
const SEND_WINDOW: usize = 256 * 1024;

/// Connect to `host` (a name or an IP address) on `port`, and wait until the
/// connection is ready.
///
/// A connection Network.framework cannot make now (it would wait for a
/// better network, or failed) fails as [`ErrorKind::Connect`] with the
/// reason it gave. Dropping the future cancels the connection.
pub(crate) async fn connect(host: &str, port: u16) -> Result<Stream, Error> {
    let stream =
        Stream::open(host, port).map_err(|error| Error::with_source(ErrorKind::Connect, error))?;
    poll_fn(|cx| stream.poll_ready(cx))
        .await
        .map_err(|error| Error::with_source(ErrorKind::Connect, error))?;
    Ok(stream)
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
}

#[derive(Default)]
struct State {
    /// `Some` once the connection is ready, or failed before it was.
    ready: Option<Result<(), NwError>>,
    /// Woken when `ready` is set.
    ready_waker: Option<Waker>,

    /// What the last receive brought, until a read takes it.
    received: Option<Data>,
    /// A receive is outstanding.
    receiving: bool,
    /// The peer closed its side.
    eof: bool,
    read_error: Option<NwError>,
    read_waker: Option<Waker>,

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
        let handler = {
            let shared = shared.clone();
            RcBlock::new(move |state: u32, error: ffi::nw_error_t| {
                // SAFETY: the error is null or live for the call.
                let error = unsafe { NwError::from_raw(error) };
                on_state(&shared, state, error);
            })
        };
        // SAFETY: the connection is live; the handler is copied by the call,
        // and the queue lives as long as the process.
        unsafe {
            ffi::nw_connection_set_queue(connection.0, queue());
            ffi::nw_connection_set_state_changed_handler(connection.0, &handler);
            ffi::nw_connection_start(connection.0);
        }
        let on_received = ReceiveBlock::new(shared.clone());
        Ok(Self {
            connection,
            shared,
            on_received,
            reading: None,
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

    /// Ask for the next bytes the peer sends.
    fn receive(&self) {
        #[cfg(test)]
        if Before::Reads.applies() {
            let completion = ReceiveBlock::new(self.shared.clone());
            // SAFETY: as below.
            unsafe {
                ffi::nw_connection_receive(self.connection.0, 1, RECEIVE_MAX, &completion.0);
            }
            return;
        }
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

/// Record a state the connection entered.
fn on_state(shared: &Shared, state: u32, error: Option<NwError>) {
    let mut guard = shared.lock();
    match state {
        ffi::NW_CONNECTION_STATE_READY => {
            guard.ready.get_or_insert(Ok(()));
        }
        // Waiting means Network.framework would retry once the network
        // changes; a request fails now instead, and the caller retries.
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
                #[cfg(test)]
                if Before::Reads.applies() {
                    comparison::copy_twice(content.as_ref());
                }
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
        #[cfg(test)]
        let bufs = if Before::Writes.applies() {
            let first = bufs.iter().position(|buf| !buf.is_empty()).unwrap_or(0);
            bufs.get(first..=first).unwrap_or(bufs)
        } else {
            bufs
        };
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
        #[cfg(test)]
        let vectored = !Before::Writes.applies();
        #[cfg(not(test))]
        let vectored = true;
        vectored
    }

    /// Ready at once, as a socket's is: every byte written is already
    /// Network.framework's, which sends it unasked. [`SEND_WINDOW`] bounds
    /// what it holds, and a shutdown waits for all of it. A send that failed
    /// fails the next write, flush or shutdown.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(not(test))]
        let _ = cx;
        #[cfg(test)]
        if Before::Flush.applies() {
            let mut state = self.shared.lock();
            if state.write_error.is_none() && state.unsent > 0 {
                state.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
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
mod tests {
    use std::future::poll_fn;
    use std::io::IoSlice;
    use std::pin::Pin;
    use std::task::Poll;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{SEND_WINDOW, connect};
    use crate::ErrorKind;

    /// Bounds each test: a connection that never becomes ready fails here.
    const BOUND: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn bytes_go_both_ways_and_each_end_sees_the_other_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            // Until the client's end of the stream.
            tcp.read_to_end(&mut request).await.unwrap();
            tcp.write_all(&request).await.unwrap();
            request
        });
        let mut stream = tokio::time::timeout(BOUND, connect("localhost", port))
            .await
            .unwrap()
            .unwrap();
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
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port))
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
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port))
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
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port))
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
        let mut stream = tokio::time::timeout(BOUND, connect("127.0.0.1", port))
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
    }

    #[tokio::test]
    async fn a_refused_connection_fails_as_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = tokio::time::timeout(BOUND, connect("127.0.0.1", port))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect);
    }

    #[tokio::test]
    async fn a_host_with_a_nul_fails_as_connect() {
        let error = connect("local\0host", 80).await.err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect);
    }
}

/// The stream as it was before the flush, vectored-write and receive changes,
/// one behaviour at a time, and the measurement that compares them.
#[cfg(test)]
mod comparison {
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::time::Instant;

    use http::{Request, Response};
    use http_body::Body as _;
    use hyper::body::Incoming;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    use super::{Data, Mapped, connect};
    use crate::tls::{Trust, with_alpn};
    use crate::{Body, Error};

    /// A behaviour the stream had before.
    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub(super) enum Before {
        /// A flush waits for every send to complete.
        Flush = 1,
        /// No vectored write: each piece is a send.
        Writes = 2,
        /// Each receive makes a block and copies its bytes twice on the
        /// queue.
        Reads = 4,
    }

    static BEFORE: AtomicU8 = AtomicU8::new(0);

    impl Before {
        pub(super) fn applies(self) -> bool {
            BEFORE.load(Relaxed) & self as u8 != 0
        }
    }

    /// The two copies a receive made: into a new buffer, then into one the
    /// connection kept.
    pub(super) fn copy_twice(data: Option<&Data>) {
        static KEPT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        if let Some(mapped) = data.and_then(Mapped::new) {
            let bytes = mapped.unread().to_vec();
            let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
            kept.clear();
            kept.extend_from_slice(&bytes);
            std::hint::black_box(&*kept);
        }
    }

    static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
    static ALLOCATED: AtomicU64 = AtomicU64::new(0);

    /// libmalloc's `malloc_logger`: called for every allocation in the
    /// process, Network.framework's and libdispatch's included.
    unsafe extern "C" fn count(kind: u32, _: usize, a: usize, b: usize, _: usize, _: u32) {
        const ALLOCATE: u32 = 2;
        const FREE: u32 = 4;
        if kind & ALLOCATE != 0 {
            // A reallocation carries the old address before the size.
            let size = if kind & FREE != 0 { b } else { a };
            ALLOCATIONS.fetch_add(1, Relaxed);
            ALLOCATED.fetch_add(size as u64, Relaxed);
        }
    }

    type Logger = Option<unsafe extern "C" fn(u32, usize, usize, usize, usize, u32)>;

    /// Starts counting allocations; `false` where libmalloc reports none.
    fn count_allocations() -> bool {
        // SAFETY: a NUL-terminated name; where found, it is a variable of
        // the type `Logger` mirrors, set once before the threads measured.
        unsafe {
            let logger = libc::dlsym(libc::RTLD_DEFAULT, c"malloc_logger".as_ptr());
            if logger.is_null() {
                return false;
            }
            logger.cast::<Logger>().write_volatile(Some(count));
            let before = ALLOCATIONS.load(Relaxed);
            libc::free(std::hint::black_box(libc::malloc(48)));
            ALLOCATIONS.load(Relaxed) > before
        }
    }

    const BODY: usize = 32 << 20;
    const ROUNDS: usize = 15;

    /// Serves HTTP/2 over TLS on its own thread: a POST's body is read to
    /// its end, a GET is answered with [`BODY`] bytes.
    fn serve() -> (u16, CertificateDer<'static>) {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = key.cert.der().clone();
        let private =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], private)
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (port, bound) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                port.send(listener.local_addr().unwrap().port()).unwrap();
                loop {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(tcp).await.unwrap();
                    tokio::spawn(async move {
                        let service = hyper::service::service_fn(answer);
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            });
        });
        (bound.recv().unwrap(), certificate)
    }

    async fn answer(request: Request<Incoming>) -> Result<Response<Body>, Error> {
        if request.method() == http::Method::GET {
            return Ok(Response::new(Body::from(vec![0; BODY])));
        }
        let mut body = request.into_body();
        let mut got = 0;
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            got += frame.unwrap().data_ref().map_or(0, bytes::Bytes::len);
        }
        assert_eq!(got, BODY);
        Ok(Response::new(Body::empty()))
    }

    /// One transfer: seconds, allocations and bytes allocated.
    async fn transfer(client: &mut http2::SendRequest<Body>, url: &str, upload: bool) -> [f64; 3] {
        let request = if upload {
            Request::post(url).body(Body::from(vec![0; BODY]))
        } else {
            Request::get(url).body(Body::empty())
        }
        .unwrap();
        let counted = [&ALLOCATIONS, &ALLOCATED].map(|counter| counter.load(Relaxed));
        let start = Instant::now();
        let mut body = client.send_request(request).await.unwrap().into_body();
        let mut got = 0;
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            got += frame.unwrap().data_ref().map_or(0, bytes::Bytes::len);
        }
        let seconds = start.elapsed().as_secs_f64();
        assert_eq!(got, if upload { 0 } else { BODY });
        #[expect(clippy::cast_precision_loss, reason = "counts far below 2^52")]
        let [count, bytes] = [(&ALLOCATIONS, counted[0]), (&ALLOCATED, counted[1])]
            .map(|(counter, before)| (counter.load(Relaxed) - before) as f64);
        [seconds, count, bytes]
    }

    /// The lower quartile, median and upper quartile.
    fn quartiles(mut samples: Vec<f64>) -> [f64; 3] {
        samples.sort_by(f64::total_cmp);
        [1, 2, 3].map(|q| samples[samples.len() * q / 4])
    }

    /// Prints throughput and allocations of HTTP/2 transfers over TLS for
    /// the stream before, after, and with each behaviour put back.
    #[test]
    #[ignore = "a measurement; run it alone, in a release build"]
    fn measure() {
        const FLUSH: u8 = Before::Flush as u8;
        const WRITES: u8 = Before::Writes as u8;
        const READS: u8 = Before::Reads as u8;
        let variants = [
            ("before", FLUSH | WRITES | READS),
            ("after", 0),
            ("after, flush as before", FLUSH),
            ("after, writes as before", WRITES),
            ("after, reads as before", READS),
        ];
        let counting = count_allocations();
        let (port, certificate) = serve();
        let url = format!("https://localhost:{port}/");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // One warm connection per variant: h2 asks about vectored writes
        // once per connection.
        let mut clients = variants.map(|(_, before)| {
            BEFORE.store(before, Relaxed);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate.clone()).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let trust = Trust::Fixed(Arc::new(with_alpn(config)));
            // The layers the pool puts under an HTTP/2 connection.
            let mut client = runtime.block_on(async {
                let tcp = connect("127.0.0.1", port).await.unwrap();
                let tls = trust.handshake("localhost", tcp).await.unwrap();
                let (sender, connection) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                        .await
                        .unwrap();
                tokio::spawn(connection);
                sender
            });
            for upload in [true, false] {
                runtime.block_on(transfer(&mut client, &url, upload));
            }
            client
        });
        for upload in [true, false] {
            let mut samples = variants.map(|_| [vec![], vec![], vec![]]);
            for round in 0..ROUNDS {
                for i in 0..variants.len() {
                    // Each round starts one variant later.
                    let i = (i + round) % variants.len();
                    BEFORE.store(variants[i].1, Relaxed);
                    let sample = runtime.block_on(transfer(&mut clients[i], &url, upload));
                    for (samples, value) in samples[i].iter_mut().zip(sample) {
                        samples.push(value);
                    }
                }
            }
            for ((name, _), [seconds, count, bytes]) in variants.iter().zip(samples) {
                #[expect(clippy::cast_precision_loss, reason = "a few MiB")]
                let mib = BODY as f64 / f64::from(1 << 20);
                let [slow, mid, fast] = quartiles(seconds.iter().map(|s| mib / s).collect());
                let [_, count, _] = quartiles(count);
                let [_, bytes, _] = quartiles(bytes);
                eprintln!(
                    "MEASURED {} | {name} | {mid:.0} MiB/s ({slow:.0} to {fast:.0}) | \
                     {:.1} allocations/MiB | {:.0} KiB allocated/MiB | counting: {counting}",
                    if upload { "upload" } else { "download" },
                    count / mib,
                    bytes / mib / 1024.0,
                );
            }
        }
    }

    /// Runs [`measure`] in a release build of its own, and writes what it
    /// printed past the test harness's capture.
    #[cfg(target_os = "macos")]
    #[test]
    fn measure_in_release() {
        let output = std::process::Command::new(env!("CARGO"))
            .args(["test", "--release", "--locked", "--lib", "--"])
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("platform::apple::connection::comparison::measure")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        std::io::Write::write_all(&mut std::io::stderr(), &output.stderr).unwrap();
        assert!(output.status.success(), "{}", output.status);
    }
}
