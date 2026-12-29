//! URL-encoded form request bodies (`application/x-www-form-urlencoded`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use euripos::http::{HeaderValue, Request, Response, header};
use euripos::{Body, Idempotent};

use super::server::{Received, client, respond, serve, url};

/// `login` as it is sent.
const LOGIN: &str = "user=ada&password=p%26s%3Ds+w%2Brd+%C3%A9";

fn login() -> Body {
    Body::from_form(&[("user", "ada"), ("password", "p&s=s w+rd é")]).expect("a form")
}

/// Answers with the request's method, its `Content-Type` and its body.
fn echo(request: &Received) -> Response<Body> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .map_or("-", |value| value.to_str().expect("ascii"));
    let body = std::str::from_utf8(request.body()).expect("utf-8");
    respond(200, format!("{} {content_type} {body}", request.method()))
}

/// An answer with `status` that has the client send another request: to
/// `/end` for a redirect, and with no wait for a retry.
fn send_again(status: u16) -> Response<Body> {
    let mut response = respond(status, ());
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, HeaderValue::from_static("/end"));
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("0"));
    response
}

/// The final answer to `request`, from a client that retries once.
async fn send(request: Request<Body>) -> String {
    let response = client(|builder| builder.max_retries(1))
        .send(request)
        .await
        .expect("a response");
    assert_eq!(response.status(), 200);
    response.into_body().text().await.expect("text")
}

#[tokio::test]
async fn a_form_is_sent_url_encoded_with_its_media_type() {
    let address = serve(|request: Received| async move { echo(&request) }).await;
    let request = Request::post(url(address, "/"))
        .body(login())
        .expect("request");
    assert_eq!(
        send(request).await,
        format!("POST application/x-www-form-urlencoded {LOGIN}")
    );
}

#[tokio::test]
async fn a_content_type_the_request_sets_is_kept() {
    let address = serve(|request: Received| async move { echo(&request) }).await;
    let request = Request::post(url(address, "/"))
        .header(header::CONTENT_TYPE, "application/x-custom")
        .body(login())
        .expect("request");
    assert_eq!(
        send(request).await,
        format!("POST application/x-custom {LOGIN}")
    );
}

#[tokio::test]
async fn the_media_type_goes_with_the_body_through_redirects_and_retries() {
    let resent = format!("POST application/x-www-form-urlencoded {LOGIN}");
    for (status, expected) in [(303, "GET - "), (307, &resent), (503, &resent)] {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let address = serve(move |request: Received| {
            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    send_again(status)
                } else {
                    echo(&request)
                }
            }
        })
        .await;
        let mut request = Request::post(url(address, "/start"))
            .body(login())
            .expect("request");
        request.extensions_mut().insert(Idempotent);
        assert_eq!(send(request).await, expected, "{status}");
        assert_eq!(requests.load(Ordering::SeqCst), 2, "{status}");
    }
}
