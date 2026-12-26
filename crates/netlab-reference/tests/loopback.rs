//! Each reference client against a loopback server: the object it prints
//! holds the fields of docs/baseline.md, "Baseline program", and counts what
//! the server saw.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use netlab_reference::{Args, HyperUtil, Reference, Reqwest, run};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The fields `crates/euripos/examples/baseline.rs` prints.
const FIELDS: [&str; 15] = [
    "bytes_received",
    "bytes_sent",
    "client",
    "complete_ms",
    "completed",
    "concurrency",
    "elapsed_ms",
    "errors",
    "failed",
    "head_ms",
    "requests",
    "statuses",
    "url",
    "version",
    "workload",
];

/// Answers a GET with 4096 bytes, and a POST with nothing once its body has
/// ended. Returns its address and the count of body bytes it received.
async fn server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let counter = counter.clone();
            let answer = service_fn(move |request: Request<Incoming>| {
                let counter = counter.clone();
                async move {
                    let length = if request.method() == Method::GET {
                        4096
                    } else {
                        0
                    };
                    let body = request.collect().await.expect("a request body").to_bytes();
                    counter.fetch_add(body.len(), Ordering::Relaxed);
                    let body = Full::new(Bytes::from(vec![0; length]));
                    Ok::<_, Infallible>(Response::new(body))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), answer),
            );
        }
    });
    (address, received)
}

async fn measure<C: Reference>(client: C, line: String) -> Value {
    let args = Args::parse(line.split_whitespace().map(str::to_owned)).expect("arguments");
    tokio::time::timeout(Duration::from_secs(30), run(client, args))
        .await
        .expect("the workload ends")
}

/// The object as a reader of the program's output gets it, with its fields
/// checked.
fn printed(object: &Value) -> Value {
    let object: Value = serde_json::from_str(&object.to_string()).expect("JSON");
    let fields: BTreeSet<_> = object
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(fields, BTreeSet::from(FIELDS));
    object
}

/// Holds `object` to each field of `expected`.
fn assert_holds(object: &Value, expected: &Value) {
    for (field, value) in expected.as_object().expect("an object") {
        assert_eq!(&object[field], value, "{field} of {object}");
    }
}

fn assert_percentiles(object: &Value) {
    for field in ["head_ms", "complete_ms"] {
        for rank in ["p50", "p90", "p99", "max"] {
            let value = object[field][rank].as_f64();
            assert!(value.is_some_and(|ms| ms > 0.0), "{field} of {object}");
        }
    }
}

async fn runs_every_workload<C: Reference>(client: C) {
    let (address, received) = server().await;
    let url = format!("http://{address}/");

    let small = format!("small {url} --requests 20 --concurrency 4");
    let small = printed(&measure(client.clone(), small).await);
    assert_holds(
        &small,
        &json!({
            "client": C::PACKAGE, "workload": "small", "url": url, "requests": 20,
            "concurrency": 4, "completed": 20, "failed": 0, "errors": {},
            "statuses": {"200": 20}, "bytes_sent": 0, "bytes_received": 20 * 4096,
        }),
    );
    assert_percentiles(&small);
    let version = small["version"].as_str().expect("the locked version");
    assert_eq!(version.split('.').count(), 3, "{version}");

    let download = printed(&measure(client.clone(), format!("download {url}")).await);
    assert_holds(
        &download,
        &json!({"workload": "download", "completed": 1, "bytes_received": 4096}),
    );

    let upload = format!("upload {url} --requests 2 --upload-bytes 100000");
    let upload = printed(&measure(client, upload).await);
    assert_holds(
        &upload,
        &json!({
            "workload": "upload", "completed": 2, "failed": 0,
            "bytes_sent": 200_000, "bytes_received": 0,
        }),
    );
    assert_percentiles(&upload);
    assert_eq!(received.load(Ordering::Relaxed), 200_000);
}

async fn reports_failures<C: Reference>(client: C) {
    // A response that ends before its body does.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.expect("a request"));
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc")
            .await
            .expect("answer");
    });
    let broken = printed(&measure(client.clone(), format!("download http://{address}/")).await);
    server.await.expect("the server answered");
    assert_holds(
        &broken,
        &json!({
            "completed": 0, "failed": 1, "errors": {"Body": 1}, "statuses": {"200": 1},
            "bytes_received": 3, "complete_ms": null,
        }),
    );
    assert!(broken["head_ms"]["p50"].is_f64(), "{broken}");

    // The listener is gone, so nothing answers there.
    let refused = printed(&measure(client, format!("download http://{address}/")).await);
    assert_holds(
        &refused,
        &json!({
            "completed": 0, "failed": 1, "errors": {"Connect": 1}, "statuses": {},
            "head_ms": null, "complete_ms": null,
        }),
    );
}

/// reqwest without the proxy of the machine the test runs on, which would
/// take the requests elsewhere.
fn reqwest() -> Reqwest {
    Reqwest::from_builder(reqwest::Client::builder().no_proxy()).expect("a client")
}

#[tokio::test]
async fn hyper_util_runs_every_workload() {
    runs_every_workload(HyperUtil::new().expect("a client")).await;
}

#[tokio::test]
async fn hyper_util_reports_failures() {
    reports_failures(HyperUtil::new().expect("a client")).await;
}

#[tokio::test]
async fn reqwest_runs_every_workload() {
    runs_every_workload(reqwest()).await;
}

#[tokio::test]
async fn reqwest_reports_failures() {
    reports_failures(reqwest()).await;
}
