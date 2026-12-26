//! A reused connection the server closed while it was idle: the request that
//! finds it closed moves to a new connection when none of it was sent, and
//! is never sent twice when some of it was.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use euripos::http::Request;
use euripos::{Client, Error, ErrorKind};
use socket2::SockRef;

/// Bounds every wait, so a request that is never answered fails the test.
const BOUND: Duration = Duration::from_secs(10);

fn client() -> Client {
    Client::builder().no_proxy().total_timeout(BOUND).build()
}

/// Reads one request with a four-byte body from `stream`; `None` when the
/// client closed it.
fn read_request(stream: &mut TcpStream) -> Option<String> {
    let mut read = Vec::new();
    let mut byte = [0];
    while !read.ends_with(b"\r\n\r\nbody") {
        match stream.read(&mut byte) {
            Ok(1) => read.push(byte[0]),
            _ => return None,
        }
    }
    Some(String::from_utf8(read).expect("a utf-8 request"))
}

fn answer(stream: &mut TcpStream) {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .expect("answer");
}

async fn post(client: &Client, address: SocketAddr) -> Result<String, Error> {
    let request = Request::post(format!("http://{address}/path?query"))
        .body("body")
        .expect("request");
    client.send(request).await?.into_body().text().await
}

/// Lets the client's connection task see the end of the last exchange.
async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

/// A server on a thread of its own that answers one request, closes the
/// connection when told to, says it has, and answers one more request on the
/// next connection. It returns the second request as it arrived.
fn closes_when_idle() -> (
    SocketAddr,
    Sender<()>,
    Receiver<()>,
    thread::JoinHandle<String>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let (close, closing) = channel();
    let (closed, wait_closed) = channel();
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().expect("the first connection");
        read_request(&mut first).expect("the first request");
        answer(&mut first);
        closing.recv_timeout(BOUND).expect("told to close");
        // The drop returns once the client's kernel has acknowledged the close,
        // so the request is not written before it arrives.
        SockRef::from(&first)
            .set_linger(Some(BOUND))
            .expect("linger");
        drop(first);
        closed.send(()).expect("the test is waiting");
        let (mut second, _) = listener.accept().expect("the second connection");
        let request = read_request(&mut second).expect("the second request");
        answer(&mut second);
        request
    });
    (address, close, wait_closed, server)
}

/// Blocks the runtime's thread, from inside it, until the close the kernel
/// has acknowledged has also reached the client's connection task.
///
/// The runtime reads a socket itself once its thread is free, so there is
/// nothing to wait for. On macOS and iOS Network.framework reports the close
/// on a thread of its own some time after the kernel has it, and wakes the
/// task from there: the wake waits in the runtime's global queue while its
/// thread is blocked.
fn block_until_close_is_delivered() {
    if !cfg!(any(target_os = "macos", target_os = "ios")) {
        return;
    }
    let runtime = tokio::runtime::Handle::current().metrics();
    let deadline = Instant::now() + BOUND;
    while runtime.global_queue_depth() == 0 {
        assert!(Instant::now() < deadline, "the close was not delivered");
        thread::sleep(Duration::from_millis(1));
    }
}

/// The close and the request reach the client's connection task together, as
/// when a server closes an idle connection just before a request. The
/// runtime has one thread and looks for socket events after every task, so
/// the order is fixed: the server closes, and the close arrives, while that
/// thread is blocked, the request is queued, the empty task runs, the runtime
/// sees the close, and only then does the connection task run and find both.
#[test]
fn a_request_that_finds_its_reused_connection_closed_moves_to_a_new_one() {
    let (address, close, closed, server) = closes_when_idle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .event_interval(1)
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let client = client();
        assert_eq!(post(&client, address).await.expect("the first"), "ok");
        settle().await;
        close.send(()).expect("the server is waiting");
        closed.recv_timeout(BOUND).expect("the server closed");
        block_until_close_is_delivered();
        tokio::spawn(async {});
        assert_eq!(post(&client, address).await.expect("the second"), "ok");
    });
    let request = server.join().expect("the server").to_ascii_lowercase();
    assert!(
        request.starts_with("post /path?query http/1.1\r\n"),
        "{request}"
    );
    assert_eq!(request.matches("\r\nhost: ").count(), 1, "{request}");
}

/// The server read the request before it closed the connection, so it may
/// have acted on it: a `POST` is not sent again.
#[tokio::test]
async fn a_request_that_was_sent_is_not_sent_again() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let (seen, requests) = channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        read_request(&mut stream).expect("the first request");
        answer(&mut stream);
        read_request(&mut stream).expect("the second request");
        drop(stream);
        while let Ok((mut stream, _)) = listener.accept() {
            if read_request(&mut stream).is_some() {
                let _ = seen.send(());
                answer(&mut stream);
            }
        }
    });
    let client = client();
    assert_eq!(post(&client, address).await.expect("the first"), "ok");
    settle().await;
    let error = post(&client, address).await.expect_err("the server closed");
    assert_eq!(error.kind(), ErrorKind::Protocol, "{error:?}");
    assert!(requests.try_recv().is_err(), "the request was sent twice");
}
