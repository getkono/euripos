//! A connection no request uses closes after the pool's idle timeout, and
//! one a request uses does not.
//!
//! The clock is moved forward rather than waited for, and runs again before a
//! test waits for anything on the wire: while it is paused it would jump to the
//! wait's own bound before the system delivered a close.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use euripos::http::{Request, Response};
use euripos::{Body, Client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::{advance, pause, resume, timeout};

/// The documented idle timeout (docs/baseline.md, "Idle connections").
const IDLE: Duration = Duration::from_secs(90);

/// More than the clock is off by, and than a test takes.
const SLACK: Duration = Duration::from_secs(20);

/// Bounds a wait for something that happens.
const BOUND: Duration = Duration::from_secs(10);

/// Bounds a wait for something that must not.
const QUIET: Duration = Duration::from_millis(50);

/// What happened to the server's connections, by the order they were
/// accepted.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Accepted(usize),
    Closed(usize),
}

/// A server that answers every request with `ok` and keeps its connections
/// open until the client closes them.
async fn server() -> (SocketAddr, UnboundedReceiver<Event>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let (events, received) = unbounded_channel();
    tokio::spawn(async move {
        let mut number = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            let events = events.clone();
            let _ = events.send(Event::Accepted(number));
            tokio::spawn(async move {
                let mut head = Vec::new();
                while let Ok(byte) = stream.read_u8().await {
                    head.push(byte);
                    if head.ends_with(b"\r\n\r\n") {
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        if stream.write_all(answer).await.is_err() {
                            break;
                        }
                        head.clear();
                    }
                }
                let _ = events.send(Event::Closed(number));
            });
            number += 1;
        }
    });
    (address, received)
}

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .total_timeout(Duration::from_hours(1))
        .read_stall_timeout(Duration::from_hours(1))
        .build()
}

async fn send(client: &Client, address: SocketAddr) -> Response<Body> {
    let request = Request::get(format!("http://{address}/"))
        .body(())
        .expect("request");
    client.send(request).await.expect("a response")
}

async fn get(client: &Client, address: SocketAddr) {
    let body = send(client, address).await.into_body().text().await;
    assert_eq!(body.expect("its body"), "ok");
}

/// The next event, or `None` when there is none in `bound`.
async fn next(events: &mut UnboundedReceiver<Event>, bound: Duration) -> Option<Event> {
    timeout(bound, events.recv()).await.ok().flatten()
}

/// Moves the clock `duration` forward.
async fn pass(duration: Duration) {
    pause();
    advance(duration).await;
    resume();
}

#[tokio::test]
async fn an_idle_connection_closes_after_the_idle_timeout() {
    let (address, mut events) = server().await;
    let client = client();
    get(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));

    pass(IDLE.saturating_sub(SLACK)).await;
    assert_eq!(next(&mut events, QUIET).await, None);
    pass(SLACK).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));

    get(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(1)));
}

/// Each request restarts the idle time of the connection it used.
#[tokio::test]
async fn a_reused_connection_closes_an_idle_timeout_after_its_last_request() {
    let (address, mut events) = server().await;
    let client = client();
    get(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));

    pass(IDLE / 2).await;
    get(&client, address).await;
    pass(IDLE.saturating_sub(SLACK)).await;
    assert_eq!(next(&mut events, QUIET).await, None);
    pass(SLACK).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
}

/// Two connections to one origin, idle since different times: each closes at
/// its own.
#[tokio::test]
async fn each_connection_to_an_origin_has_its_own_idle_time() {
    let (address, mut events) = server().await;
    let client = client();
    let first = send(&client, address).await;
    let second = send(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(1)));

    first.into_body().bytes().await.expect("its body");
    pass(IDLE / 2).await;
    second.into_body().bytes().await.expect("its body");
    pass(IDLE / 2).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
    assert_eq!(next(&mut events, QUIET).await, None);
    pass(IDLE / 2).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(1)));
}

/// A connection whose response is still being read is not idle, however long
/// the caller takes.
#[tokio::test]
async fn a_connection_in_use_outlives_the_idle_timeout() {
    let (address, mut events) = server().await;
    let client = client();
    // An idle connection beside it, so that the timeout does fire.
    let idle = send(&client, address).await;
    let used = send(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(1)));
    idle.into_body().bytes().await.expect("its body");

    pass(IDLE).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
    pass(IDLE * 2).await;
    assert_eq!(next(&mut events, QUIET).await, None);
    assert_eq!(used.into_body().text().await.expect("its body"), "ok");
    get(&client, address).await;
    assert_eq!(next(&mut events, QUIET).await, None, "it was not reused");
}

/// Dropping the client closes its idle connections at once, not when they
/// would have expired.
#[tokio::test]
async fn dropping_the_client_closes_its_idle_connections() {
    let (address, mut events) = server().await;
    let client = client();
    get(&client, address).await;
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
    drop(client);
    assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
}

/// Uploads of different sizes. hyper reaches the end of one by another path
/// when less than its write buffer's limit, about 400 KiB, is left the last
/// time the socket takes some. These are closer together than that and span
/// more than a socket takes at once, so some of them end each way.
fn uploads() -> impl Iterator<Item = Bytes> {
    const SMALLEST: usize = 8 << 20;
    const STEP: usize = 256 << 10;
    const SIZES: usize = 24;

    let longest = Bytes::from(vec![b'x'; SMALLEST + STEP * SIZES]);
    (0..SIZES).map(move |size| longest.slice(..SMALLEST + STEP * size))
}

/// A connection whose upload outlived its response closes once the upload is
/// sent, though the server says nothing more.
#[tokio::test]
async fn a_connection_closes_once_an_upload_that_outlived_its_response_is_sent() {
    let client = client();
    for upload in uploads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let request = Request::post(format!("http://{address}/"))
            .body(Body::from(upload.clone()))
            .expect("request");
        let (response, mut stream) = tokio::join!(client.send(request), async {
            let (mut stream, _) = listener.accept().await.expect("a connection");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("a request head"));
            }
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(answer).await.expect("the early answer");
            stream
        });
        let response = response.expect("the early answer");
        response.into_body().bytes().await.expect("its body");

        let mut received = Vec::with_capacity(upload.len());
        let closed = timeout(BOUND, stream.read_to_end(&mut received)).await;
        assert_eq!(received.len(), upload.len(), "the whole upload arrives");
        assert!(closed.is_ok(), "{} bytes: it stayed open", upload.len());
    }
}

fn current_thread() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// A connection `client` leaves idle on `runtime` closes in time.
fn an_idle_connection_closes_on(runtime: &Runtime, client: &Client) {
    runtime.block_on(async {
        let (address, mut events) = server().await;
        get(client, address).await;
        assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
        pass(IDLE).await;
        assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
    });
}

/// A client outlives the runtime a connection went idle on: idle connections
/// still close on the next one.
#[test]
fn idle_connections_close_on_a_later_runtime() {
    let client = client();
    let first = current_thread();
    first.block_on(async {
        let (address, _events) = server().await;
        get(&client, address).await;
    });
    drop(first);
    an_idle_connection_closes_on(&current_thread(), &client);
}

/// The same when the first runtime still exists but nothing drives it, as
/// between two `block_on` calls.
#[test]
fn idle_connections_close_while_an_earlier_runtime_is_not_driven() {
    let client = client();
    let first = current_thread();
    first.block_on(async {
        let (address, _events) = server().await;
        get(&client, address).await;
    });
    an_idle_connection_closes_on(&current_thread(), &client);
    drop(first);
}

/// A connection past its time is not handed out, though its timer has not
/// fired: that is on another runtime, whose clock this test does not move.
/// The connection itself still works there, so nothing else stops its reuse.
#[test]
fn an_expired_connection_is_not_reused_before_its_timer_fires() {
    let client = client();
    let first = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let (address, mut events) = first.block_on(async {
        let (address, mut events) = server().await;
        get(&client, address).await;
        assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
        (address, events)
    });
    current_thread().block_on(async {
        assert_eq!(next(&mut events, QUIET).await, None);
        pass(IDLE).await;
        get(&client, address).await;
        // The two ends of the server race to report.
        let seen = [
            next(&mut events, BOUND).await,
            next(&mut events, BOUND).await,
        ];
        assert!(seen.contains(&Some(Event::Closed(0))), "{seen:?}");
        assert!(seen.contains(&Some(Event::Accepted(1))), "{seen:?}");
    });
}
