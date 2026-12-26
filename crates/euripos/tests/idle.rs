//! A connection no request uses closes after the pool's idle timeout, and
//! one a request uses does not.
//!
//! The clock is moved forward rather than waited for, and runs again before a
//! test waits for anything on the wire: while it is paused it would jump to the
//! wait's own bound before the system delivered a close.

use std::net::SocketAddr;
use std::time::Duration;

use euripos::http::{Request, Response};
use euripos::{Body, Client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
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

/// A client outlives the runtime a connection went idle on: idle connections
/// still close on the next one.
#[test]
fn idle_connections_close_on_a_later_runtime() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    };
    let client = client();
    let first = runtime();
    first.block_on(async {
        let (address, _events) = server().await;
        get(&client, address).await;
    });
    drop(first);
    runtime().block_on(async {
        let (address, mut events) = server().await;
        get(&client, address).await;
        assert_eq!(next(&mut events, BOUND).await, Some(Event::Accepted(0)));
        pass(IDLE).await;
        assert_eq!(next(&mut events, BOUND).await, Some(Event::Closed(0)));
    });
}
