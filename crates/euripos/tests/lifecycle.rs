//! What suspending and resuming a client does to its connections, its timers
//! and its requests.
//!
//! The server runs on a runtime of its own, so every task on the client's is
//! the client's: a connection, or the timer of an idle one.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use euripos::http::{Request, Response};
use euripos::{Body, Client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::Mutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::timeout;

/// Bounds a wait for something that happens.
const BOUND: Duration = Duration::from_secs(10);

/// Bounds a wait for something that must not.
const QUIET: Duration = Duration::from_millis(50);

/// What happened to the server's connections, by the order they were
/// accepted.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Accepted(usize),
    /// A request arrived.
    Asked(usize),
    Closed(usize),
}

/// A server that answers each request once told to.
struct Server {
    address: SocketAddr,
    events: UnboundedReceiver<Event>,
    /// Lets one request be answered: its head, or the rest of its body.
    answers: UnboundedSender<&'static str>,
    /// Taken to stop it: a test may drop the server on its own runtime, which
    /// must not wait.
    runtime: Option<Runtime>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

const WHOLE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n";
const REST: &str = "ok";

impl Server {
    /// Writes what `answers` is sent, in order, to the connection whose
    /// request came last.
    fn start() -> Self {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        let listener = {
            let _entered = runtime.enter();
            TcpListener::from_std(listener).expect("a listener")
        };
        let address = listener.local_addr().expect("address");
        let (sender, events) = unbounded_channel();
        let (answers, mut wanted) = unbounded_channel::<&'static str>();
        // The write half of each connection, and the one last asked on.
        let writers = Arc::new(Mutex::new((Vec::<OwnedWriteHalf>::new(), 0)));
        let answering = writers.clone();
        runtime.spawn(async move {
            while let Some(answer) = wanted.recv().await {
                let (writers, latest) = &mut *answering.lock().await;
                let writer = &mut writers[*latest];
                writer.write_all(answer.as_bytes()).await.expect("answer");
            }
        });
        runtime.spawn(async move {
            let mut number = 0;
            while let Ok((stream, _)) = listener.accept().await {
                let _ = sender.send(Event::Accepted(number));
                let (mut reader, writer) = stream.into_split();
                writers.lock().await.0.push(writer);
                let (sender, writers) = (sender.clone(), writers.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while let Ok(byte) = reader.read_u8().await {
                        head.push(byte);
                        if head.ends_with(b"\r\n\r\n") {
                            head.clear();
                            writers.lock().await.1 = number;
                            let _ = sender.send(Event::Asked(number));
                        }
                    }
                    let _ = sender.send(Event::Closed(number));
                });
                number += 1;
            }
        });
        Self {
            address,
            events,
            answers,
            runtime: Some(runtime),
        }
    }

    fn answer(&self, answer: &'static str) {
        self.answers.send(answer).expect("the server runs");
    }

    async fn expect(&mut self, expected: Event) {
        let event = timeout(BOUND, self.events.recv()).await;
        assert_eq!(event.expect("in time"), Some(expected));
    }

    async fn expect_nothing(&mut self) {
        let event = timeout(QUIET, self.events.recv()).await;
        assert!(event.is_err(), "{event:?}");
    }

    /// Sends a request and reads its answer, on the connection `number`,
    /// which is new if `new`.
    async fn get(&mut self, client: &Client, number: usize, new: bool) {
        self.answer_after_asked(client, number, new, WHOLE)
            .await
            .into_body()
            .bytes()
            .await
            .expect("its body");
    }

    async fn answer_after_asked(
        &mut self,
        client: &Client,
        number: usize,
        new: bool,
        answer: &'static str,
    ) -> Response<Body> {
        let sent = tokio::spawn(client.send(request(self.address)));
        if new {
            self.expect(Event::Accepted(number)).await;
        }
        self.expect(Event::Asked(number)).await;
        self.answer(answer);
        sent.await.expect("no panic").expect("a response")
    }
}

fn request(address: SocketAddr) -> Request<()> {
    Request::get(format!("http://{address}/"))
        .body(())
        .expect("request")
}

fn client() -> Client {
    Client::builder().no_proxy().total_timeout(BOUND).build()
}

fn current_thread() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// Waits until the client has no task left, and so no connection and no timer.
async fn no_task_is_left() {
    let metrics = Handle::current().metrics();
    timeout(BOUND, async {
        while metrics.num_alive_tasks() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("a connection or a timer stayed");
}

/// On a `current_thread` runtime, as every test here.
#[tokio::test]
async fn a_suspended_client_has_no_connection_and_no_timer() {
    let mut server = Server::start();
    let client = client();
    server.get(&client, 0, true).await;
    server.expect_nothing().await;
    assert!(Handle::current().metrics().num_alive_tasks() > 0);

    client.suspend();
    server.expect(Event::Closed(0)).await;
    no_task_is_left().await;

    client.resume();
    no_task_is_left().await;
    server.get(&client, 1, true).await;
    server.get(&client, 1, false).await;
}

/// The system froze the process before its runtime ran again, and the
/// connection died meanwhile: the server closed it, or it is gone with nothing
/// to say so. The client's end has seen nothing of either when the next
/// request is sent.
#[test]
fn the_first_request_after_a_resume_does_not_use_a_connection_that_died() {
    for closed in [true, false] {
        let runtime = current_thread();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let client = client();
        // Answers one request on a new connection, and no other on it.
        let get = || {
            let sent = client.send(request(address));
            let sent = runtime.spawn(async { sent.await?.into_body().text().await });
            let accepting = listener.try_clone().expect("a listener");
            let server = std::thread::spawn(move || answer_one(&accepting));
            let body = runtime.block_on(sent).expect("no panic");
            assert_eq!(body.expect("an answer"), "ok");
            server.join().expect("a new connection")
        };

        let first = get();
        client.suspend();
        let silent = (!closed).then_some(first);
        client.resume();
        get();
        drop(silent);
    }
}

fn answer_one(listener: &std::net::TcpListener) -> std::net::TcpStream {
    use std::io::{Read as _, Write as _};
    let (mut stream, _) = listener.accept().expect("a connection");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).expect("a request");
        head.extend(byte);
    }
    stream.write_all(WHOLE.as_bytes()).expect("answer");
    stream
}

/// It is answered while the client is suspended, and its connection closes
/// then.
#[tokio::test]
async fn a_request_in_flight_goes_on_through_a_suspend() {
    let mut server = Server::start();
    let client = client();
    let sent = tokio::spawn(client.send(request(server.address)));
    server.expect(Event::Accepted(0)).await;
    server.expect(Event::Asked(0)).await;

    client.suspend();
    server.expect_nothing().await;
    server.answer(HEAD);
    let response = sent.await.expect("no panic").expect("a response");
    server.expect_nothing().await;
    server.answer(REST);
    let body = response.into_body().text().await;
    assert_eq!(body.expect("its body"), "ok");
    server.expect(Event::Closed(0)).await;
    no_task_is_left().await;
}

/// A body read across a suspend and a resume ends as it would have, but no
/// later request trusts its connection: it was open while the process may have
/// been frozen.
#[tokio::test]
async fn a_connection_in_use_across_a_suspend_is_not_reused() {
    let mut server = Server::start();
    let client = client();
    let response = server.answer_after_asked(&client, 0, true, HEAD).await;
    client.suspend();
    client.resume();

    server.answer(REST);
    let body = response.into_body().text().await;
    assert_eq!(body.expect("its body"), "ok");
    server.expect(Event::Closed(0)).await;
    server.get(&client, 1, true).await;
    server.get(&client, 1, false).await;
}

/// The same for one made while the client was suspended.
#[tokio::test]
async fn a_connection_in_use_at_a_resume_is_not_reused() {
    let mut server = Server::start();
    let client = client();
    client.suspend();
    let response = server.answer_after_asked(&client, 0, true, HEAD).await;
    client.resume();
    // Beside it, a request of the resumed client, whose connection is kept.
    server.get(&client, 1, true).await;

    drop(response);
    server.expect(Event::Closed(0)).await;
    server.get(&client, 1, false).await;
}

#[tokio::test]
async fn a_request_sent_while_suspended_succeeds_and_leaves_nothing_behind() {
    let mut server = Server::start();
    let client = client();
    client.suspend();
    // One still unread beside it does not keep the other's connection open.
    let unread = server.answer_after_asked(&client, 0, true, HEAD).await;
    for number in 1..3 {
        server.get(&client, number, true).await;
        server.expect(Event::Closed(number)).await;
    }
    drop(unread);
    server.expect(Event::Closed(0)).await;
    no_task_is_left().await;
}

#[tokio::test]
async fn a_repeated_or_unpaired_call_does_nothing() {
    let mut server = Server::start();
    let client = client();
    client.resume();
    server.get(&client, 0, true).await;
    client.resume();
    server.get(&client, 0, false).await;

    client.suspend();
    server.expect(Event::Closed(0)).await;
    client.suspend();
    client.resume();
    server.get(&client, 1, true).await;
    client.resume();
    server.get(&client, 1, false).await;
    server.expect_nothing().await;
}

#[tokio::test]
async fn clones_are_suspended_and_resumed_together() {
    let mut server = Server::start();
    let client = client();
    let clone = client.clone();
    server.get(&client, 0, true).await;
    clone.suspend();
    server.expect(Event::Closed(0)).await;
    server.get(&client, 1, true).await;
    server.expect(Event::Closed(1)).await;

    client.resume();
    server.get(&clone, 2, true).await;
    server.get(&client, 2, false).await;
}

/// As an app calls them, from a thread that has no runtime. The connection
/// closes once the runtime it was left idle on is driven again.
#[test]
fn neither_call_needs_a_runtime() {
    let mut server = Server::start();
    let client = client();
    let runtime = current_thread();
    runtime.block_on(server.get(&client, 0, true));
    client.suspend();
    client.resume();
    runtime.block_on(async {
        server.expect(Event::Closed(0)).await;
        no_task_is_left().await;
        server.get(&client, 1, true).await;
    });

    // The runtime may also be gone.
    drop(runtime);
    client.suspend();
    client.resume();
    current_thread().block_on(async {
        server.expect(Event::Closed(1)).await;
        server.get(&client, 2, true).await;
    });
}
