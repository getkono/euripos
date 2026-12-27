//! The retry policy: which requests a client that retries sends again, and
//! when. The waits themselves are unit tests in `src/retry.rs`.

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::mpsc::{Receiver, channel};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use euripos::http::{Method, Request, StatusCode};
use euripos::{Body, Client, ClientBuilder, ErrorKind, Idempotent};
use socket2::{Domain, Socket, Type};

/// Bounds every wait, so a request that is never answered fails the test.
const BOUND: Duration = Duration::from_secs(20);

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const BUSY: &str = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nbusy";
/// Closes the connection instead of answering.
const CLOSE: &str = "";

fn retrying(max: u32) -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .total_timeout(BOUND)
        .max_retries(max)
}

/// A server that gives each of `answers` to one request, each on a
/// connection of its own, and the requests as they arrived. Later requests
/// get the last answer.
fn server(answers: &'static [&'static str]) -> (SocketAddr, Receiver<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let address = listener.local_addr().expect("address");
    (address, serve(listener, answers))
}

fn serve(listener: TcpListener, answers: &'static [&'static str]) -> Receiver<String> {
    let (seen, requests) = channel();
    thread::spawn(move || {
        let last = answers.last().expect("an answer");
        for answer in answers.iter().chain(std::iter::repeat(last)) {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            if seen.send(read_request(&mut stream)).is_err() {
                return;
            }
            // The client may have what it needs before the end.
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    requests
}

/// One request with its body, in lowercase.
fn read_request(stream: &mut TcpStream) -> String {
    let mut read = Vec::new();
    let mut byte = [0];
    loop {
        stream.read_exact(&mut byte).expect("the request arrives");
        read.push(byte[0]);
        let text = String::from_utf8_lossy(&read).to_ascii_lowercase();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .map_or(0, |length| length.parse().expect("a length"));
        // A streaming body arrives chunked, and ends with the empty chunk.
        let chunked = head.contains("\r\ntransfer-encoding: chunked");
        if (chunked && body.ends_with("0\r\n\r\n")) || (!chunked && body.len() == length) {
            return text;
        }
    }
}

fn request(method: Method, address: SocketAddr) -> Request<&'static str> {
    Request::builder()
        .method(method)
        .uri(format!("http://{address}/path"))
        .body("body")
        .expect("request")
}

/// What the server saw, once the request is over.
fn seen(requests: &Receiver<String>) -> Vec<String> {
    requests.try_iter().collect()
}

#[tokio::test]
async fn an_idempotent_request_is_sent_again_when_its_connection_breaks() {
    let (address, requests) = server(&[CLOSE, OK]);
    let client = retrying(1).build();
    let response = client
        .send(request(Method::PUT, address))
        .await
        .expect("the retry is answered");
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen(&requests);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0], seen[1]);
    assert!(seen[1].starts_with("put /path http/1.1\r\n"), "{seen:?}");
    assert!(seen[1].ends_with("\r\n\r\nbody"), "{seen:?}");
}

#[tokio::test]
async fn nothing_is_retried_unless_the_client_is_told_to() {
    let (address, requests) = server(&[CLOSE, OK]);
    let client = Client::builder().no_proxy().total_timeout(BOUND).build();
    let error = client
        .send(request(Method::GET, address))
        .await
        .expect_err("the server closed");
    assert_eq!(error.kind(), ErrorKind::Protocol, "{error:?}");
    assert_eq!(seen(&requests).len(), 1);

    let (address, requests) = server(&[BUSY, OK]);
    let response = client
        .send(request(Method::GET, address))
        .await
        .expect("an answer");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(seen(&requests).len(), 1);
}

#[tokio::test]
async fn a_post_is_sent_again_only_when_it_is_marked_idempotent() {
    let client = retrying(1).build();
    let (address, requests) = server(&[CLOSE, OK]);
    let error = client
        .send(request(Method::POST, address))
        .await
        .expect_err("the server closed");
    assert_eq!(error.kind(), ErrorKind::Protocol, "{error:?}");
    assert_eq!(seen(&requests).len(), 1);

    let (address, requests) = server(&[CLOSE, OK]);
    let mut marked = request(Method::POST, address);
    marked.extensions_mut().insert(Idempotent);
    let response = client.send(marked).await.expect("the retry is answered");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(seen(&requests).len(), 2);
}

/// An answer with no body leaves its connection usable, so the retry does not
/// make another (#113).
#[tokio::test]
async fn a_retry_after_an_answer_with_no_body_reuses_the_connection() {
    for busy in ["429 Too Many Requests", "503 Service Unavailable"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        // Only one connection is accepted, so a retry on another one fails.
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            drop(listener);
            let busy = format!("HTTP/1.1 {busy}\r\ncontent-length: 0\r\n\r\n");
            for answer in [busy.as_str(), OK] {
                read_request(&mut stream);
                stream.write_all(answer.as_bytes()).expect("an answer");
            }
        });
        let response = retrying(1)
            .build()
            .send(request(Method::GET, address))
            .await
            .expect("the retry is answered on the same connection");
        assert_eq!(response.status(), StatusCode::OK, "{busy}");
        server.join().expect("both requests on one connection");
    }
}

/// The mark is about the request, which a `307` or `308` resends as it was,
/// so it holds at the next origin too.
#[tokio::test]
async fn a_marked_post_is_sent_again_where_a_redirect_led() {
    for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
        for marked in [true, false] {
            let (next, followed) = server(&[CLOSE, OK]);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let first = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("a connection");
                read_request(&mut stream);
                let redirect = format!(
                    "HTTP/1.1 {status}\r\nlocation: http://{next}/next\r\n\
                     content-length: 0\r\n\r\n"
                );
                stream.write_all(redirect.as_bytes()).expect("an answer");
            });
            let mut request = request(Method::POST, address);
            if marked {
                request.extensions_mut().insert(Idempotent);
            }
            let sent = retrying(1).build().send(request).await;
            first.join().expect("the redirect is sent");
            let seen = seen(&followed);
            assert!(
                seen.iter().all(|seen| seen.starts_with("post /next ")),
                "{seen:?}"
            );
            if marked {
                let response = sent.expect("the retry is answered");
                assert_eq!(response.status(), StatusCode::OK, "{status}");
                assert_eq!(seen.len(), 2, "{status}");
            } else {
                let error = sent.expect_err("the server closed");
                assert_eq!(error.kind(), ErrorKind::Protocol, "{error:?}");
                assert_eq!(seen.len(), 1, "{status}");
            }
        }
    }
}

/// A body whose source can be read once.
struct Once(Option<&'static [u8]>);

impl http_body::Body for Once {
    type Data = bytes::Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<bytes::Bytes>, Infallible>>> {
        let data = self.0.take().map(bytes::Bytes::from_static);
        Poll::Ready(data.map(|data| Ok(http_body::Frame::data(data))))
    }
}

#[tokio::test]
async fn a_streaming_body_is_not_sent_again() {
    let (address, requests) = server(&[BUSY, OK]);
    let request = Request::put(format!("http://{address}/"))
        .body(Body::wrap(Once(Some(b"body"))))
        .expect("request");
    let response = retrying(1).build().send(request).await.expect("an answer");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(seen(&requests).len(), 1);
}

/// The answer that asked for the retry counts as one: its cookies are kept.
#[tokio::test]
async fn a_retry_waits_for_retry_after_and_carries_the_cookies_set_since() {
    let (address, requests) = server(&[
        "HTTP/1.1 429 Too Many Requests\r\nretry-after: 1\r\nset-cookie: seen=yes\r\n\
         content-length: 0\r\n\r\n",
        OK,
    ]);
    let client = retrying(1).cookie_store(true).build();
    let start = Instant::now();
    let response = client
        .send(request(Method::GET, address))
        .await
        .expect("an answer");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(start.elapsed() >= Duration::from_secs(1));
    let seen = seen(&requests);
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].contains("\r\ncookie: "), "{seen:?}");
    assert!(seen[1].contains("\r\ncookie: seen=yes\r\n"), "{seen:?}");
}

#[tokio::test]
async fn the_last_answer_is_returned_whole_once_the_retries_are_spent() {
    let (address, requests) = server(&[BUSY]);
    let response = retrying(2)
        .build()
        .send(request(Method::GET, address))
        .await
        .expect("an answer");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.into_body().text().await.expect("a body"), "busy");
    assert_eq!(seen(&requests).len(), 3);
}

#[tokio::test]
async fn an_answer_that_asks_for_too_long_a_wait_is_returned_at_once() {
    let (address, requests) = server(&[
        "HTTP/1.1 503 Service Unavailable\r\nretry-after: 3600\r\ncontent-length: 0\r\n\r\n",
        OK,
    ]);
    let start = Instant::now();
    let response = retrying(1)
        .build()
        .send(request(Method::GET, address))
        .await
        .expect("an answer");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "3600");
    assert!(start.elapsed() < BOUND / 2);
    assert_eq!(seen(&requests).len(), 1);
}

/// The retries of a request are counted across the redirects it follows, and
/// a retry goes to where the last redirect led.
#[tokio::test]
async fn a_retry_after_a_redirect_goes_to_the_new_location() {
    let (address, requests) = server(&[
        "HTTP/1.1 303 See Other\r\nlocation: /next\r\nconnection: close\r\n\
         content-length: 0\r\n\r\n",
        CLOSE,
        CLOSE,
        OK,
    ]);
    // Not idempotent, until the redirect makes it a `GET`.
    let error = retrying(1)
        .build()
        .send(request(Method::POST, address))
        .await
        .expect_err("the one retry failed too");
    assert_eq!(error.kind(), ErrorKind::Protocol, "{error:?}");
    let seen = seen(&requests);
    let lines: Vec<_> = seen.iter().filter_map(|seen| seen.lines().next()).collect();
    assert_eq!(
        lines,
        [
            "post /path http/1.1",
            "get /next http/1.1",
            "get /next http/1.1"
        ]
    );
}

#[tokio::test]
async fn a_request_is_sent_once_the_server_accepts_connections() {
    // Bound, so no other test takes the port, but refusing connections.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("a socket");
    socket
        .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .expect("bind");
    let address = socket
        .local_addr()
        .expect("address")
        .as_socket()
        .expect("an IP address");
    let error = Client::builder()
        .no_proxy()
        .build()
        .send(request(Method::GET, address))
        .await
        .expect_err("nothing listens yet");
    assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");

    let client = retrying(5).build();
    let sent = tokio::spawn(client.send(request(Method::GET, address)));
    // Shorter than the first wait, so the first attempt is refused.
    tokio::time::sleep(Duration::from_millis(100)).await;
    socket.listen(8).expect("listen");
    let requests = serve(socket.into(), &[OK]);
    let response = sent.await.expect("it does not panic").expect("an answer");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(seen(&requests).len(), 1);
}
