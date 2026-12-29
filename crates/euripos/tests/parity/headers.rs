//! Default headers and `User-Agent`.

use std::net::SocketAddr;

use euripos::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, header};
use euripos::{Body, Client};

use super::server::{Received, client, respond, serve, url};

const KEY: HeaderName = HeaderName::from_static("x-api-key");
const TAG: HeaderName = HeaderName::from_static("x-tag");

/// Every value the server received for the headers these tests set, as
/// `name=value` lines.
fn describe(request: &Received) -> String {
    let mut lines = Vec::new();
    for name in [
        header::AUTHORIZATION,
        header::CONTENT_TYPE,
        header::USER_AGENT,
        KEY,
        TAG,
    ] {
        for value in request.headers().get_all(&name) {
            lines.push(format!("{name}={}", value.to_str().expect("ascii")));
        }
    }
    lines.join("\n")
}

/// A server that answers with [`describe`], redirecting first where the query
/// says to.
async fn describing() -> SocketAddr {
    serve(|request: Received| async move {
        match request.uri().query() {
            Some(to) => redirect(to),
            None => respond(200, describe(&request)),
        }
    })
    .await
}

fn redirect(to: &str) -> Response<Body> {
    let mut response = respond(303, ());
    response
        .headers_mut()
        .insert(header::LOCATION, to.parse().expect("a header value"));
    response
}

fn headers<const N: usize>(pairs: [(HeaderName, &'static str); N]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(name, HeaderValue::from_static(value));
    }
    headers
}

async fn send(client: &Client, request: Request<Body>) -> String {
    let response = client.send(request).await.expect("a response");
    assert_eq!(response.status(), 200);
    response.into_body().text().await.expect("text")
}

async fn get(client: &Client, uri: String) -> String {
    send(client, Request::get(uri).body(Body::empty()).expect("GET")).await
}

#[tokio::test]
async fn no_user_agent_is_sent_by_default() {
    let address = describing().await;
    assert_eq!(get(&client(|builder| builder), url(address, "/")).await, "");
}

#[tokio::test]
async fn every_request_carries_the_defaults_with_all_their_values() {
    let address = describing().await;
    let client = client(|builder| {
        builder
            .default_headers(headers([(TAG, "a"), (TAG, "b")]))
            .user_agent(HeaderValue::from_static("app/1"))
    });
    for client in [&client, &client.clone()] {
        assert_eq!(
            get(client, url(address, "/")).await,
            "user-agent=app/1\nx-tag=a\nx-tag=b"
        );
    }
}

#[tokio::test]
async fn a_header_on_the_request_replaces_the_default() {
    let address = describing().await;
    let client = client(|builder| {
        builder
            .default_headers(headers([(TAG, "a"), (TAG, "b"), (KEY, "default")]))
            .user_agent(HeaderValue::from_static("app/1"))
    });
    let request = Request::get(url(address, "/"))
        .header(TAG, "own")
        .header(header::USER_AGENT, "own/2")
        .body(Body::empty())
        .expect("request");
    assert_eq!(
        send(&client, request).await,
        "user-agent=own/2\nx-api-key=default\nx-tag=own"
    );
}

#[tokio::test]
async fn the_media_type_of_the_body_wins_over_a_default() {
    let address = describing().await;
    let client =
        client(|builder| builder.default_headers(headers([(header::CONTENT_TYPE, "text/plain")])));
    let post = |body| Request::post(url(address, "/")).body(body).expect("POST");
    let json = Body::from_json("value").expect("json");
    assert_eq!(
        send(&client, post(json)).await,
        "content-type=application/json"
    );
    assert_eq!(
        send(&client, post(Body::from("text"))).await,
        "content-type=text/plain"
    );
}

/// As one on the request does, a default takes the place of the header the
/// client would send for its codings and its cookies.
#[tokio::test]
async fn a_default_replaces_what_the_client_would_send() {
    let address = serve(|request: Received| async move {
        let values = |name| {
            let values = request.headers().get_all(name);
            values.iter().cloned().collect::<Vec<_>>()
        };
        let seen = format!(
            "{:?} {:?}",
            values(header::ACCEPT_ENCODING),
            values(header::COOKIE)
        );
        let mut response = respond(200, seen);
        response
            .headers_mut()
            .insert(header::SET_COOKIE, HeaderValue::from_static("stored=1"));
        response
    })
    .await;
    let client = client(|builder| {
        builder.cookie_store(true).default_headers(headers([
            (header::ACCEPT_ENCODING, "identity"),
            (header::COOKIE, "own=1"),
        ]))
    });
    for _ in 0..2 {
        assert_eq!(
            get(&client, url(address, "/")).await,
            r#"["identity"] ["own=1"]"#
        );
    }
}

#[tokio::test]
async fn a_later_call_replaces_the_defaults_it_names_and_keeps_the_others() {
    let address = describing().await;
    let agent = || HeaderValue::from_static("app/1");
    let named = client(|builder| {
        builder
            .default_headers(headers([(TAG, "a"), (TAG, "b"), (KEY, "kept")]))
            .user_agent(agent())
            .default_headers(headers([
                (TAG, "c"),
                (TAG, "d"),
                (header::USER_AGENT, "map"),
            ]))
    });
    assert_eq!(
        get(&named, url(address, "/")).await,
        "user-agent=map\nx-api-key=kept\nx-tag=c\nx-tag=d"
    );
    let set = client(|builder| {
        builder
            .default_headers(headers([(header::USER_AGENT, "map")]))
            .user_agent(agent())
    });
    assert_eq!(get(&set, url(address, "/")).await, "user-agent=app/1");
}

/// A client whose defaults hold two credentials, one known by its name and
/// one marked sensitive, a `Content-Type`, and two ordinary headers.
fn with_credentials() -> Client {
    let mut defaults = headers([
        (header::AUTHORIZATION, "Bearer secret"),
        (header::CONTENT_TYPE, "text/plain"),
        (TAG, "a"),
    ]);
    let mut key = HeaderValue::from_static("secret");
    key.set_sensitive(true);
    defaults.insert(KEY, key);
    client(|builder| {
        builder
            .default_headers(defaults)
            .user_agent(HeaderValue::from_static("app/1"))
    })
}

#[tokio::test]
async fn defaults_follow_a_redirect_within_the_origin() {
    let address = describing().await;
    // The redirect to a bodiless `GET` drops the media type.
    assert_eq!(
        get(&with_credentials(), url(address, "/?/end")).await,
        "authorization=Bearer secret\nuser-agent=app/1\nx-api-key=secret\nx-tag=a"
    );
}

/// The first origin redirects to the second, which redirects once more within
/// itself: a stripped default comes back on neither hop.
#[tokio::test]
async fn sensitive_defaults_do_not_reach_another_origin_or_a_later_hop() {
    let other = describing().await;
    let address = describing().await;
    let client = with_credentials();
    let end = url(other, "/end");
    let through = url(other, "/?/end");
    for target in [end, through] {
        assert_eq!(
            get(&client, url(address, &format!("/?{target}"))).await,
            "user-agent=app/1\nx-tag=a",
            "{target}"
        );
    }
    // The client still sends them to the first origin.
    assert!(
        get(&client, url(address, "/"))
            .await
            .contains("authorization=Bearer secret")
    );
}
