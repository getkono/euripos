//! A response with no body leaves its connection ready for the next request,
//! whether or not the caller reads the body.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use euripos::http::{Method, Request, StatusCode};
use euripos::{Body, Client};
use http_body::Frame;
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

/// An upload that sends one piece and then never another.
struct Stalled(Option<Bytes>);

impl http_body::Body for Stalled {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.0.take() {
            Some(piece) => Poll::Ready(Some(Ok(Frame::data(piece)))),
            None => Poll::Pending,
        }
    }
}

fn stalled() -> Body {
    Body::wrap(Stalled(Some(Bytes::from_static(b"piece"))))
}

/// A server that answers a `POST` with `answer` as soon as its head arrives
/// and reads no more from that connection, and answers every `GET` with a
/// bare `200`; and how many connections it accepted.
async fn early_server(answer: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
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
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    if head.starts_with(b"POST ") {
                        let _ = stream.write_all(answer.as_bytes()).await;
                        // The connection stays open, its upload unread.
                        std::future::pending::<()>().await;
                    }
                    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                    if stream.write_all(ok).await.is_err() {
                        return;
                    }
                    head.clear();
                }
            });
        }
    });
    (address, accepted)
}

/// Posts `upload` to a server that gives `answer` before reading it, reads
/// the response to its end, then sends a `GET`. Returns the first response's
/// status and how many connections the two used.
async fn after_an_early_answer(upload: Body, answer: &'static str) -> (StatusCode, usize) {
    let (address, accepted) = early_server(answer).await;
    let client = Client::builder()
        .no_proxy()
        .total_timeout(Duration::from_secs(10))
        .build();
    let request = Request::post(format!("http://{address}/"))
        .body(upload)
        .expect("request");
    let response = client.send(request).await.expect("the early answer");
    let status = response.status();
    response.into_body().bytes().await.expect("its body");
    let request = Request::get(format!("http://{address}/"))
        .body(())
        .expect("request");
    let response = client
        .send(request)
        .await
        .expect("a request that does not wait for the upload");
    assert_eq!(response.status(), StatusCode::OK);
    (status, accepted.load(Ordering::SeqCst))
}

const TOO_LARGE: &str = "HTTP/1.1 413 Content Too Large\r\ncontent-length: 0\r\n\r\n";

/// A response that overtakes its request's upload leaves the connection busy
/// with that upload: the next request opens another.
#[tokio::test]
async fn an_early_empty_response_does_not_hand_on_a_connection_still_uploading() {
    let (status, connections) = after_an_early_answer(stalled(), TOO_LARGE).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(connections, 2);
}

/// The same for the request a redirect leads to.
#[tokio::test]
async fn an_early_redirect_is_not_followed_on_a_connection_still_uploading() {
    let answer = "HTTP/1.1 303 See Other\r\nlocation: /done\r\ncontent-length: 0\r\n\r\n";
    let (status, connections) = after_an_early_answer(stalled(), answer).await;
    assert_eq!(status, StatusCode::OK);
    // The follow-up's connection then serves the second request.
    assert_eq!(connections, 2);
}

/// The same when the early response has a body, read to its end.
#[tokio::test]
async fn an_early_response_read_to_its_end_does_not_hand_on_a_connection_still_uploading() {
    let answer = "HTTP/1.1 413 Content Too Large\r\ncontent-length: 5\r\n\r\nlarge";
    let (status, connections) = after_an_early_answer(stalled(), answer).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(connections, 2);
}

/// An upload held in memory is given to the connection whole, long before
/// the last of it is written: more than the socket buffers hold is still on
/// its way when the answer arrives.
#[tokio::test]
async fn an_upload_not_yet_written_out_keeps_its_connection_busy() {
    let upload = Body::from(vec![0; 64 << 20]);
    let (status, connections) = after_an_early_answer(upload, TOO_LARGE).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(connections, 2);
}

/// An upload of `left` more pieces, each ready when asked for.
struct Pieces {
    piece: Bytes,
    left: usize,
}

impl http_body::Body for Pieces {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let Some(left) = self.left.checked_sub(1) else {
            return Poll::Ready(None);
        };
        self.left = left;
        Poll::Ready(Some(Ok(Frame::data(self.piece.clone()))))
    }
}

/// The connection an early response leaves behind is not reused, and still
/// sends the rest of its upload: here far more than the socket buffers hold,
/// which the server reads only once the caller is done with the response.
#[tokio::test]
async fn an_upload_that_outlives_its_response_is_still_sent() {
    const PIECE: usize = 1 << 20;
    const PIECES: usize = 32;

    let in_memory = Body::from(vec![b'x'; PIECE * PIECES]);
    let streamed = Body::wrap(Pieces {
        piece: Bytes::from(vec![b'x'; PIECE]),
        left: PIECES,
    });
    for (kind, upload) in [("in memory", in_memory), ("streamed", streamed)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (finish, finished) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("a connection");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("a request head"));
            }
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(answer).await.expect("the early answer");
            finished.await.expect("the caller is done");
            // No byte of the chunked framing is an `x`.
            let mut received = 0;
            let mut buffer = vec![0; 1 << 16];
            while received < PIECE * PIECES {
                let read = stream.read(&mut buffer).await.expect("the upload");
                if read == 0 {
                    break;
                }
                received += buffer[..read]
                    .iter()
                    .map(|byte| usize::from(*byte == b'x'))
                    .sum::<usize>();
            }
            received
        });
        let client = Client::builder()
            .no_proxy()
            .total_timeout(Duration::from_secs(10))
            .build();
        let request = Request::post(format!("http://{address}/"))
            .body(upload)
            .expect("request");
        let response = client.send(request).await.expect("the early answer");
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().bytes().await.expect("its body");
        finish.send(()).expect("the server waits");
        let received = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the rest of the upload arrives")
            .expect("the server");
        assert_eq!(received, PIECE * PIECES, "{kind}");
    }
}

/// An upload the server read in full before it answered is no obstacle.
#[tokio::test]
async fn an_unread_empty_response_to_a_finished_upload_keeps_its_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                while let Ok(byte) = stream.read_u8().await {
                    request.push(byte);
                    if request.ends_with(b"last piece") {
                        let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
                        if stream.write_all(answer).await.is_err() {
                            return;
                        }
                        request.clear();
                    }
                }
            });
        }
    });
    let client = Client::builder()
        .no_proxy()
        .total_timeout(Duration::from_secs(10))
        .build();
    for upload in [
        Body::from("last piece"),
        Body::wrap(Body::from("last piece")),
        Body::from("last piece"),
    ] {
        let request = Request::post(format!("http://{address}/"))
            .body(upload)
            .expect("request");
        let response = client.send(request).await.expect("a response");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
