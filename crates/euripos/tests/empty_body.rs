//! A response with no body leaves its connection ready for the next request,
//! whether or not the caller reads the body.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use euripos::Client;
use euripos::http::{Method, Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A server that answers every request on every connection with `answer`,
/// except one for `/done`, which gets a bare `200`; and how many connections
/// it accepted.
async fn server(answer: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while let Ok(byte) = stream.read_u8().await {
                    head.push(byte);
                    if head.ends_with(b"\r\n\r\n") {
                        let answer = if head.starts_with(b"GET /done ") {
                            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
                        } else {
                            answer
                        };
                        if stream.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                        head.clear();
                    }
                }
            });
        }
    });
    (address, accepted)
}

/// How many connections two requests in a row use, when the first response
/// is dropped unread.
async fn connections(method: Method, answer: &'static str, status: StatusCode) -> usize {
    let (address, accepted) = server(answer).await;
    let client = Client::builder()
        .no_proxy()
        .total_timeout(Duration::from_secs(10))
        .build();
    for _ in 0..2 {
        let request = Request::builder()
            .method(method.clone())
            .uri(format!("http://{address}/"))
            .body(())
            .expect("request");
        let response = client.send(request).await.expect("a response");
        assert_eq!(response.status(), status);
        drop(response);
    }
    accepted.load(Ordering::SeqCst)
}

#[tokio::test]
async fn an_unread_empty_response_keeps_its_connection() {
    for (method, answer, status) in [
        (
            Method::GET,
            "HTTP/1.1 204 No Content\r\n\r\n",
            StatusCode::NO_CONTENT,
        ),
        (
            Method::GET,
            "HTTP/1.1 304 Not Modified\r\n\r\n",
            StatusCode::NOT_MODIFIED,
        ),
        (
            Method::HEAD,
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n",
            StatusCode::OK,
        ),
        (
            Method::GET,
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            StatusCode::OK,
        ),
    ] {
        assert_eq!(connections(method, answer, status).await, 1, "{answer}");
    }
}

#[tokio::test]
async fn a_redirect_with_no_body_is_followed_on_its_connection() {
    let answer = "HTTP/1.1 302 Found\r\nlocation: /done\r\ncontent-length: 0\r\n\r\n";
    assert_eq!(connections(Method::GET, answer, StatusCode::OK).await, 1);
}

/// A body the caller leaves unread is still in the way: its connection is
/// closed rather than handed to the next request.
#[tokio::test]
async fn an_unread_body_still_closes_its_connection() {
    let answer = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
    assert_eq!(connections(Method::GET, answer, StatusCode::OK).await, 2);
}
