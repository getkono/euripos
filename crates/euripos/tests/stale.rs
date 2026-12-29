//! A reused connection the server closed under a request: one that was sent is
//! never sent twice. One that was not moves to a new connection, which
//! `client::tests` covers: only there can a test wait for the close.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

use euripos::http::Request;
use euripos::{Client, Error, ErrorKind};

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
