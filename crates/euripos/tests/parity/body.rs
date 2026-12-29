//! Streaming request bodies through `Body::wrap`, and reading response
//! bodies with `chunk`, `bytes` and `text` (RFC 9112 §6, RFC 9113 §8.1,
//! RFC 9110 §8.6), and the trailers of both.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use euripos::http::{HeaderMap, HeaderValue, Request, header};
use euripos::{Body, ErrorKind};
use http_body::{Body as _, Frame, SizeHint};
use tokio::sync::mpsc;

use super::server::{Received, Trailers, client, is_http2, respond, serve, url};

/// A request body fed through a channel, of unknown length unless `exact`.
struct Channel {
    receiver: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
    exact: Option<u64>,
}

impl http_body::Body for Channel {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.get_mut().receiver.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.exact.map_or_else(SizeHint::new, SizeHint::with_exact)
    }
}

/// A body that yields `pieces` and ends, its length `exact` when given.
fn channel(pieces: Vec<Result<Bytes, io::Error>>, exact: Option<u64>) -> Body {
    let frames = pieces.into_iter().map(|piece| piece.map(Frame::data));
    frames_of(frames.collect(), exact)
}

/// [`channel`], of frames.
fn frames_of(frames: Vec<Result<Frame<Bytes>, io::Error>>, exact: Option<u64>) -> Body {
    let (sender, receiver) = mpsc::channel(frames.len().max(1));
    for frame in frames {
        sender.try_send(frame).expect("room for every frame");
    }
    Body::wrap(Channel { receiver, exact })
}

/// The trailers `x-checksum: 7`.
pub(super) fn trailers() -> HeaderMap {
    HeaderMap::from_iter([("x-checksum".parse().expect("a name"), HeaderValue::from(7))])
}

/// A body of `data`, then [`trailers`].
pub(super) fn with_trailers(data: &'static [u8]) -> Body {
    let frames = vec![
        Ok(Frame::data(Bytes::from_static(data))),
        Ok(Frame::trailers(trailers())),
    ];
    frames_of(frames, None)
}

/// Echoes the request body, and its framing in `x-framing`.
async fn echo(request: Received) -> euripos::http::Response<Body> {
    let framing = if request.headers().contains_key(header::TRANSFER_ENCODING) {
        "chunked".to_owned()
    } else {
        request
            .headers()
            .get(header::CONTENT_LENGTH)
            .map_or("none".to_owned(), |length| {
                format!("length {}", length.to_str().expect("ascii"))
            })
    };
    let mut response = respond(200, request.into_body());
    response
        .headers_mut()
        .insert("x-framing", framing.parse().expect("a header value"));
    response
}

#[tokio::test]
async fn a_wrapped_body_of_unknown_length_is_sent_without_a_length() {
    let address = serve(echo).await;
    let body = channel(
        vec![Ok(Bytes::from("hello, ")), Ok(Bytes::from("world"))],
        None,
    );
    let request = Request::post(url(address, "/"))
        .body(body)
        .expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    // HTTP/2 frames every body, and has no chunked coding (RFC 9113 §8.2.2).
    let framing = if is_http2() { "none" } else { "chunked" };
    assert_eq!(response.headers()["x-framing"], framing);
    let text = response.into_body().text().await.expect("the echo");
    assert_eq!(text, "hello, world");
}

#[tokio::test]
async fn a_wrapped_body_of_exact_length_is_sent_with_content_length() {
    let address = serve(echo).await;
    let body = channel(vec![Ok(Bytes::from("12345"))], Some(5));
    let request = Request::put(url(address, "/")).body(body).expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    assert_eq!(response.headers()["x-framing"], "length 5");
    assert_eq!(
        response.into_body().bytes().await.expect("the echo"),
        "12345"
    );
}

#[tokio::test]
async fn an_error_from_a_wrapped_body_fails_the_request_as_a_body_error() {
    let address = serve(echo).await;
    let body = channel(
        vec![
            Ok(Bytes::from("partial")),
            Err(io::Error::other("the source broke")),
        ],
        None,
    );
    let request = Request::post(url(address, "/"))
        .body(body)
        .expect("request");
    let error = client(|builder| builder)
        .send(request)
        .await
        .expect_err("the body failed");
    assert_eq!(error.kind(), ErrorKind::Body, "{error:?}");
    let mut cause: Option<&dyn std::error::Error> = Some(&error);
    let mut found = false;
    while let Some(current) = cause {
        found |= current.to_string() == "the source broke";
        cause = current.source();
    }
    assert!(found, "the source's error is in the chain: {error:?}");
}

#[tokio::test]
async fn chunk_yields_the_response_body_piece_by_piece_then_none() {
    let address = serve(|_| async {
        let pieces = vec![Ok(Bytes::from("one")), Ok(Bytes::from("two"))];
        respond(200, channel(pieces, None))
    })
    .await;
    let request = Request::get(url(address, "/")).body(()).expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    let mut body = response.into_body();
    let mut all = Vec::new();
    while let Some(chunk) = body.chunk().await.expect("a piece") {
        assert!(!chunk.is_empty());
        all.extend_from_slice(&chunk);
    }
    assert_eq!(all, b"onetwo");
    assert_eq!(body.chunk().await.expect("still at its end"), None);
}

/// Trailers are no part of the data, and are read as a frame.
#[tokio::test]
async fn the_trailers_of_a_response_are_skipped_by_chunk_and_read_as_a_frame() {
    let address = serve(|_| async {
        let mut response = respond(200, with_trailers(b"data"));
        // Without it hyper's server sends no trailers over HTTP/1.1.
        let headers = response.headers_mut();
        headers.insert(header::TRAILER, HeaderValue::from_static("x-checksum"));
        response
    })
    .await;
    let client = client(|builder| builder);
    let get = || {
        Request::get(url(address, "/"))
            .header(header::TE, "trailers")
            .body(())
            .expect("request")
    };
    let mut body = client.send(get()).await.expect("a response").into_body();
    assert_eq!(body.chunk().await.expect("the data").expect("data"), "data");
    assert_eq!(body.chunk().await.expect("the end"), None);

    let mut body = client.send(get()).await.expect("a response").into_body();
    assert_eq!(body.chunk().await.expect("the data").expect("data"), "data");
    let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
    let frame = frame.expect("a frame").expect("the trailers");
    assert_eq!(frame.into_trailers().expect("trailers"), trailers());
}

#[tokio::test]
async fn the_trailers_of_a_wrapped_body_are_sent() {
    let address = serve(|request: Received| async move {
        let trailers = request.extensions().get::<Trailers>().expect("trailers");
        assert_eq!(request.body(), "data");
        let mut response = respond(200, ());
        response.headers_mut().extend(trailers.0.clone());
        response
    })
    .await;
    let request = Request::post(url(address, "/"))
        // Without it hyper sends no trailers over HTTP/1.1.
        .header(header::TRAILER, "x-checksum")
        .body(with_trailers(b"data"))
        .expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    assert_eq!(response.headers()["x-checksum"], "7");
}

#[tokio::test]
async fn text_fails_as_decode_when_the_body_is_not_utf8() {
    let address = serve(|_| async { respond(200, &b"\xff\xfe"[..]) }).await;
    let request = Request::get(url(address, "/")).body(()).expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    let error = response.into_body().text().await.expect_err("not UTF-8");
    assert_eq!(error.kind(), ErrorKind::Decode);
}

#[tokio::test]
async fn bytes_of_an_empty_response_is_empty() {
    let address = serve(|_| async { respond(204, ()) }).await;
    let request = Request::get(url(address, "/")).body(()).expect("request");
    let response = client(|builder| builder)
        .send(request)
        .await
        .expect("a response");
    assert!(
        response
            .into_body()
            .bytes()
            .await
            .expect("no body")
            .is_empty()
    );
}
